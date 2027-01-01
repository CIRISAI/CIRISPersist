//! V310 on a store that already holds grant slots: the column is added, the
//! rows stay as they were, and `grant_row` is NULL (a NULL slot is confirmed
//! lazily on its next read, never rewritten by the migration).
//!
//! The store is built, then put back as V309 left it: the column dropped, a
//! slot written in the old shape, and V310 forgotten by the history table.
//! Opening it again applies V310 over the held row. Both backends.
#![cfg(feature = "sqlite")]

#[cfg(all(feature = "postgres", feature = "test-anchor"))]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const ALG: &str = "x25519_mlkem768_aes256_gcm_hkdf_sha256";

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x63; 32]),
        "grant-row-upgrade".into(),
        None,
        None,
    ))
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(
    feature = "ceg-under-test",
    ignore = "it asks SQLite itself, its tables or its plans (#1389)"
)]
async fn v310_applies_over_held_slots_sqlite() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("upgrade.db");
    let dsn = format!("sqlite:///{}", path.display());
    drop(Engine::with_signer(signer(), &dsn).await.expect("engine"));

    // Put the store back as V309 left it, with one slot in the old shape.
    {
        let sql = rusqlite::Connection::open(&path).expect("open the file");
        sql.execute_batch(
            "DROP INDEX disclosure_seals_by_address; \
             ALTER TABLE federation_blob_key_grants DROP COLUMN grant_row;",
        )
        .expect("drop the column");
        sql.execute(
            "INSERT INTO federation_blob_key_grants \
             (at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, cohort_scope) \
             VALUES (?1, 'a-key', ?2, 'a wrap', 'self')",
            rusqlite::params![vec![7u8; 32], ALG],
        )
        .expect("a slot of the old shape");
        let gone = sql
            .execute(
                "DELETE FROM refinery_schema_history WHERE version = 310",
                [],
            )
            .expect("forget V310");
        assert_eq!(gone, 1, "V310 was recorded as applied");
        // Every later migration is undone too, so the store is as V309 left
        // it: refinery refuses a store with a later version applied over a
        // missing V310. Each migration after V310 adds its undo here.
        sql.execute_batch(
            "DROP TABLE file_tree_cache; \
             DELETE FROM refinery_schema_history WHERE version = 311;",
        )
        .expect("undo V311");
        sql.execute_batch(
            "DROP INDEX ceg_statements_family_sub; \
             DELETE FROM refinery_schema_history WHERE version = 312;",
        )
        .expect("undo V312");
        sql.execute_batch("DELETE FROM refinery_schema_history WHERE version = 313;")
            .expect("undo V313");
        sql.execute_batch(
            "DROP INDEX federation_dag_chunks_by_stream; \
             DELETE FROM refinery_schema_history WHERE version = 320; \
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
        .expect("undo V314");
        let later: i64 = sql
            .query_row(
                "SELECT COUNT(*) FROM refinery_schema_history WHERE version > 310",
                [],
                |r| r.get(0),
            )
            .expect("history");
        assert_eq!(later, 0, "no migration after V310 is left applied");
    }

    drop(Engine::with_signer(signer(), &dsn).await.expect("reopened"));
    let sql = rusqlite::Connection::open(&path).expect("open the file");
    let (wrap, row): (String, Option<String>) = sql
        .query_row(
            "SELECT wrapped_dek, grant_row FROM federation_blob_key_grants \
             WHERE recipient_key_id = 'a-key'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("the slot survived");
    assert_eq!(wrap, "a wrap", "the migration rewrites nothing");
    assert_eq!(row, None, "an old slot has no grant row");
    let applied: i64 = sql
        .query_row(
            "SELECT COUNT(*) FROM refinery_schema_history WHERE version = 310",
            [],
            |r| r.get(0),
        )
        .expect("history");
    assert_eq!(applied, 1, "V310 applied again");
}

#[cfg(all(feature = "postgres", feature = "test-anchor"))]
#[tokio::test(flavor = "multi_thread")]
async fn v310_applies_over_held_slots_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let first = Engine::with_signer(signer(), &dsn).await.expect("engine");
    let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(conn);
    client
        .batch_execute(
            "DROP INDEX cirislens.disclosure_seals_by_address; \
             ALTER TABLE cirislens.federation_blob_key_grants DROP COLUMN grant_row",
        )
        .await
        .expect("drop the column");
    client
        .execute(
            "INSERT INTO cirislens.federation_blob_key_grants \
             (at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, cohort_scope) \
             VALUES ($1, 'a-key', $2, 'a wrap', 'self')",
            &[&vec![7u8; 32], &ALG],
        )
        .await
        .expect("a slot of the old shape");
    let gone = client
        .execute(
            "DELETE FROM ciris_persist_schema_history WHERE version = 310",
            &[],
        )
        .await
        .expect("forget V310");
    assert_eq!(gone, 1, "V310 was recorded as applied");
    // A database that never ran V310 never ran V311 either.
    client
        .batch_execute(
            "DROP TABLE cirislens.file_tree_cache; \
             DELETE FROM ciris_persist_schema_history WHERE version = 311",
        )
        .await
        .expect("undo V311");
    client
        .batch_execute(
            "DROP INDEX cirislens.ceg_statements_family_sub; \
             DELETE FROM ciris_persist_schema_history WHERE version = 312",
        )
        .await
        .expect("undo V312");
    client
        .batch_execute("DELETE FROM ciris_persist_schema_history WHERE version = 313")
        .await
        .expect("undo V313");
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
        .expect("undo V314");
    let later: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM ciris_persist_schema_history WHERE version > 310",
            &[],
        )
        .await
        .expect("history")
        .get(0);
    assert_eq!(later, 0, "no migration after V310 is left applied");

    // The process has migrated this database; a restarted one would not know.
    first
        .postgres_backend()
        .expect("postgres")
        .forget_migration_guard_for_tests();
    drop(first);
    drop(Engine::with_signer(signer(), &dsn).await.expect("reopened"));
    let row = client
        .query_one(
            "SELECT wrapped_dek, grant_row FROM cirislens.federation_blob_key_grants \
             WHERE recipient_key_id = 'a-key'",
            &[],
        )
        .await
        .expect("the slot survived");
    assert_eq!(
        row.get::<_, String>(0),
        "a wrap",
        "the migration rewrites nothing"
    );
    assert_eq!(
        row.get::<_, Option<String>>(1),
        None,
        "an old slot has no grant row"
    );
    fresh_pg::drop_pg(&base, &name).await;
}
