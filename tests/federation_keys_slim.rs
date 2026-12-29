//! v63.0.0 (V313) -- the edition-2 key rows, slim.
//!
//! A fresh projection writes the row slim: `registration_envelope` names the
//! statement row and `scrub_signature_classical` is empty. A fat row (what
//! V312 and before wrote) is slimmed by V313 on a reopen, and every reader
//! answers as before: the edition, the key halves, the hashes, the row id.
//! Both backends.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(all(feature = "postgres", feature = "test-anchor"))]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use chrono::{TimeZone, Utc};
use ciris_persist::federation::edition2::projection::{
    edition_of_key_record, slim_key_envelope, KeyProjection, ProjectionSet, EDITION_TWO,
    STATEMENT_ROW_MEMBER,
};
use ciris_persist::federation::{FederationDirectory, KeyRecord};
use ciris_verify_core::edition2::identity_ref;

const KID: [u8; 32] = [0x41; 32];
const ROW: [u8; 32] = [0x77; 32];

fn projection() -> KeyProjection {
    let at = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let iref = identity_ref(&KID);
    KeyProjection {
        key_id: iref.clone(),
        pubkey_ed25519_base64: "A".repeat(44),
        pubkey_ml_dsa_65_base64: "B".repeat(2604),
        identity_type: "agent".to_owned(),
        valid_from: at,
        valid_until: None,
        // The fat form the projector builds: the statement hex rides along.
        registration_envelope: serde_json::json!({
            "payload": "x".repeat(4000),
            "ceg_statement": "ab".repeat(3000),
        }),
        original_content_hash: "cd".repeat(32),
        scrub_signature_classical: "S".repeat(6000),
        scrub_key_id: iref,
        scrub_timestamp: at,
        persist_row_hash: hex::encode(ROW),
        attestation_evidence: serde_json::json!({}),
        record_row_id: ROW,
        kid: KID,
    }
}

fn assert_slim(r: &KeyRecord) {
    assert_eq!(r.registration_envelope, slim_key_envelope(&ROW));
    assert_eq!(
        r.registration_envelope[STATEMENT_ROW_MEMBER],
        hex::encode(ROW)
    );
    assert_eq!(
        r.scrub_signature_classical, "",
        "the signature is the statement row's"
    );
}

fn same_but_the_two_columns(a: &KeyRecord, b: &KeyRecord) {
    let (mut a, mut b) = (a.clone(), b.clone());
    for r in [&mut a, &mut b] {
        r.registration_envelope = serde_json::Value::Null;
        r.scrub_signature_classical.clear();
    }
    assert_eq!(
        serde_json::to_value(&a).unwrap(),
        serde_json::to_value(&b).unwrap(),
        "every other column answers the same"
    );
}

async fn witness<D: FederationDirectory>(
    open: impl Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = D>>>,
    make_fat: impl Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
) {
    let key_id = identity_ref(&KID);
    let dir = open().await;
    dir.upsert_edition2_key_projection(&ProjectionSet {
        keys: vec![projection()],
        revocations: Vec::new(),
    })
    .await
    .expect("project");
    let fresh = dir.lookup_public_key(&key_id).await.unwrap().expect("row");
    assert_slim(&fresh);
    assert_eq!(edition_of_key_record(&fresh), EDITION_TWO);
    assert_eq!(dir.key_edition(&key_id).await.unwrap(), Some(2));
    drop(dir);

    // Put the row back as V312 wrote it, and forget V313.
    make_fat().await;
    let dir = open().await;
    let slimmed = dir.lookup_public_key(&key_id).await.unwrap().expect("row");
    assert_slim(&slimmed);
    assert_eq!(edition_of_key_record(&slimmed), EDITION_TWO);
    assert_eq!(dir.key_edition(&key_id).await.unwrap(), Some(2));
    same_but_the_two_columns(&fresh, &slimmed);

    // A second open applies nothing more, and a re-projection is a no-op.
    drop(dir);
    let dir = open().await;
    dir.upsert_edition2_key_projection(&ProjectionSet {
        keys: vec![projection()],
        revocations: Vec::new(),
    })
    .await
    .expect("re-project");
    let again = dir.lookup_public_key(&key_id).await.unwrap().expect("row");
    assert_eq!(
        serde_json::to_value(&again).unwrap(),
        serde_json::to_value(&slimmed).unwrap()
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn v313_slims_a_fat_row_sqlite() {
    use ciris_persist::store::{Backend, SqliteBackend};
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("slim.db").display().to_string();
    let open = {
        let path = path.clone();
        move || -> std::pin::Pin<Box<dyn std::future::Future<Output = SqliteBackend>>> {
            let path = path.clone();
            Box::pin(async move {
                let b = SqliteBackend::open(path).await.unwrap();
                b.run_migrations().await.unwrap();
                b
            })
        }
    };
    let make_fat = {
        let path = path.clone();
        move || -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> {
            let path = path.clone();
            Box::pin(async move {
                let sql = rusqlite::Connection::open(&path).unwrap();
                let n = sql
                    .execute(
                        "UPDATE federation_keys SET registration_envelope = ?1, \
                         scrub_signature_classical = ?2 WHERE edition = 2",
                        rusqlite::params![
                            serde_json::to_string(&projection().registration_envelope).unwrap(),
                            "S".repeat(6000)
                        ],
                    )
                    .unwrap();
                assert_eq!(n, 1);
                let len: i64 = sql
                    .query_row(
                        "SELECT length(registration_envelope) FROM federation_keys WHERE edition = 2",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(len > 8000, "the row is fat before V313");
                assert_eq!(
                    sql.execute(
                        "DELETE FROM refinery_schema_history WHERE version = 313",
                        []
                    )
                    .unwrap(),
                    1,
                    "V313 was recorded"
                );
                // Every later migration is undone too, so refinery sees no
                // later version over the forgotten V313.
                sql.execute_batch(
                    "DELETE FROM refinery_schema_history WHERE version = 320; \
             DROP TABLE local_agent_records; DROP TABLE local_agent_record_views; \
             DROP TABLE local_agent_record_origins; DROP TABLE local_agent_record_feed; \
             DELETE FROM refinery_schema_history WHERE version = 319; \
             DROP TABLE ceg_room_rows; \
             DELETE FROM refinery_schema_history WHERE version = 318; \
             DROP INDEX ceg_statements_typ; DROP TABLE local_voice_proofs; \
             DELETE FROM refinery_schema_history WHERE version = 317; \
             DROP TABLE local_blob_received; \
             DELETE FROM refinery_schema_history WHERE version = 316; \
             DROP TABLE local_root_edges_carried; \
                     DELETE FROM refinery_schema_history WHERE version = 315; \
                     DROP TABLE local_removal_acks; \
                     DELETE FROM refinery_schema_history WHERE version = 314;",
                )
                .unwrap();
            })
        }
    };
    witness(open, make_fat).await;
}

#[cfg(all(feature = "postgres", feature = "test-anchor"))]
#[tokio::test(flavor = "multi_thread")]
async fn v313_slims_a_fat_row_postgres() {
    use ciris_persist::store::{Backend, PostgresBackend};
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let open = {
        let dsn = dsn.clone();
        move || -> std::pin::Pin<Box<dyn std::future::Future<Output = PostgresBackend>>> {
            let dsn = dsn.clone();
            Box::pin(async move {
                let b = PostgresBackend::connect(&dsn).await.unwrap();
                // The DDL runs once per process per database; a restarted
                // node would not remember it did.
                b.forget_migration_guard_for_tests();
                b.run_migrations().await.unwrap();
                b
            })
        }
    };
    let make_fat = {
        let dsn = dsn.clone();
        move || -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> {
            let dsn = dsn.clone();
            Box::pin(async move {
                let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
                    .await
                    .unwrap();
                tokio::spawn(conn);
                let env = serde_json::to_string(&projection().registration_envelope).unwrap();
                let sig = "S".repeat(6000);
                let n = client
                    .execute(
                        "UPDATE cirislens.federation_keys SET registration_envelope = $1, \
                         scrub_signature_classical = $2 WHERE edition = 2",
                        &[&env, &sig],
                    )
                    .await
                    .unwrap();
                assert_eq!(n, 1);
                let gone = client
                    .execute(
                        "DELETE FROM ciris_persist_schema_history WHERE version = 313",
                        &[],
                    )
                    .await
                    .unwrap();
                assert_eq!(gone, 1, "V313 was recorded");
                client
                    .batch_execute(
                        "DROP INDEX cirislens.federation_dag_chunks_by_stream; \
             DELETE FROM ciris_persist_schema_history WHERE version = 320; \
             DROP TABLE cirislens.local_agent_records; \
             DROP TABLE cirislens.local_agent_record_views; \
             DROP TABLE cirislens.local_agent_record_origins; \
             DROP TABLE cirislens.local_agent_record_feed; \
             DELETE FROM ciris_persist_schema_history WHERE version = 319; \
             DROP TABLE cirislens.ceg_room_rows; \
             DELETE FROM ciris_persist_schema_history WHERE version = 318; \
             DROP INDEX cirislens.ceg_statements_typ; DROP TABLE cirislens.local_voice_proofs; \
             DELETE FROM ciris_persist_schema_history WHERE version = 317; \
             DROP TABLE cirislens.local_blob_received; \
             DELETE FROM ciris_persist_schema_history WHERE version = 316; \
             DROP TABLE cirislens.local_root_edges_carried; \
                         DELETE FROM ciris_persist_schema_history WHERE version = 315; \
                         DROP TABLE cirislens.local_removal_acks; \
                         DELETE FROM ciris_persist_schema_history WHERE version = 314",
                    )
                    .await
                    .unwrap();
            })
        }
    };
    witness(open, make_fat).await;
    fresh_pg::drop_pg(&base, &name).await;
}
