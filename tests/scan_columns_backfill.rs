//! v62.7.0 (V309; CIRISPersist#1330) — a store whose rows were held before
//! the scan columns existed answers the indexed lookups as a fresh one does,
//! once it is opened.
//!
//! The store is built, then put back in the state V308 left it: the V309
//! columns NULL, `index_v` 0, and no `attached_head_digest` names. Opening it
//! again reads every statement for them (`backfill_sqlite`), and the
//! selectors and heads then equal the scan's own answer.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::ask::rows::{decode_statement, Scan};
use ciris_persist::federation::edition2::index_reads::{RowSelector, ATTACHED_ROLE};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

async fn put(
    d: &dyn FederationDirectory,
    n: u64,
    family: &str,
    sub: &str,
    extra: Vec<(&str, Value)>,
) -> RowId {
    let mut p = vec![("asserted_at", Value::Uint(1_000 + n))];
    p.extend(extra);
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x31 ^ 0x55; 32], &[0x31; 32]);
    let bytes =
        sign_row_statement(&key, IDENT, sub, "scores", family, &map(p), vec![]).expect("sign");
    let a = decode_statement(&bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

async fn open(path: &std::path::Path) -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "scan-backfill".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, &format!("sqlite:///{}", path.display()))
        .await
        .expect("engine")
}

/// The rows the store holds before it is put back as V308 left it: a root,
/// an occurrence row carrying key members, and a row naming the root by its
/// `attached_head_digest`.
async fn seed(d: &dyn FederationDirectory) -> (RowId, RowId, RowId) {
    let root = put(d, 0, "chat:general", "S-root", vec![]).await;
    let occurrence = put(
        d,
        1,
        "identity:occurrence",
        "KO",
        vec![
            ("identity_key_id", t("KI")),
            ("occurrence_key_id", t("KOCC")),
        ],
    )
    .await;
    let attached = put(
        d,
        2,
        "chat:general",
        "S-att",
        vec![
            ("attached_head_digest", Value::Bytes(root.0.to_vec())),
            ("refs", map(vec![("prev", row_ref(&root.0))])),
        ],
    )
    .await;
    (root, occurrence, attached)
}

/// After the open: the columns and the attached name are back, and every
/// selector and head equals the whole scan's.
async fn verify(d: &dyn FederationDirectory, root: RowId, occurrence: RowId, attached: RowId) {
    let scan = Scan::of(d).await.expect("whole scan");
    let heads = d
        .edition2_row_heads(&[occurrence, attached])
        .await
        .expect("heads");
    assert_eq!(heads[&occurrence].identity_key_id.as_deref(), Some("KI"));
    assert_eq!(
        heads[&occurrence].occurrence_key_id.as_deref(),
        Some("KOCC")
    );
    assert!(
        heads[&attached].names.contains(&root),
        "the attached head is a name again"
    );
    for sel in [
        RowSelector::OccurrenceKey("KI".into()),
        RowSelector::LaneRows("KOCC".into()),
        RowSelector::Naming(root),
        RowSelector::Over(vec![root]),
        RowSelector::Past(vec![attached]),
    ] {
        let got: BTreeSet<RowId> = d
            .edition2_rows_where(&sel)
            .await
            .expect("rows_where")
            .into_iter()
            .collect();
        assert_eq!(got, scan.select(&sel), "{sel:?}");
    }
    assert!(d
        .edition2_rows_where(&RowSelector::Naming(root))
        .await
        .expect("naming")
        .contains(&attached));
    for id in scan.rows.keys() {
        assert_eq!(
            d.edition2_row_heads(&[*id]).await.expect("head").get(id),
            scan.head_of(id).as_ref()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(
    feature = "ceg-under-test",
    ignore = "it asks SQLite itself, its tables or its plans (#1389)"
)]
async fn rows_held_before_the_columns_are_read_at_the_open() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("backfill.db");
    let (root, occurrence, attached) = {
        let engine = open(&path).await;
        let dir = engine.federation_directory();
        seed(dir.as_ref()).await
    };

    // Put the store back as V308 left it.
    {
        let sql = rusqlite::Connection::open(&path).expect("open the file");
        let before: i64 = sql
            .query_row(
                "SELECT COUNT(*) FROM ceg_statements WHERE index_v = 0",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(
            before, 0,
            "every row written by V309 code is indexed at insert"
        );
        sql.execute_batch(&format!(
            "UPDATE ceg_statements SET identity_key_id = NULL, occurrence_key_id = NULL, \
             index_v = 0; DELETE FROM ceg_row_names WHERE role = '{ATTACHED_ROLE}';"
        ))
        .expect("strip");
    }

    let engine = open(&path).await;
    let dir = engine.federation_directory();
    {
        let sql = rusqlite::Connection::open(&path).expect("open the file");
        let left: i64 = sql
            .query_row(
                "SELECT COUNT(*) FROM ceg_statements WHERE index_v = 0",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(left, 0, "the open read every statement");
    }
    verify(dir.as_ref(), root, occurrence, attached).await;
}

/// v62.7.0 (review) — the same on postgres: the open reads every statement
/// held before for its columns and its attached name, in one transaction per
/// batch (a statement is never marked read without its name).
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn rows_held_before_the_columns_are_read_at_the_open_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let signer = || {
        Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x62; 32]),
            "scan-backfill-pg".into(),
            None,
            None,
        ))
    };
    let (root, occurrence, attached) = {
        let engine = Engine::with_signer(signer(), &dsn).await.expect("engine");
        let dir = engine.federation_directory();
        seed(dir.as_ref()).await
    };
    let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(conn);
    let pending = || async {
        client
            .query_one(
                "SELECT count(*) FROM cirislens.ceg_statements WHERE index_v = 0",
                &[],
            )
            .await
            .expect("count")
            .get::<_, i64>(0)
    };
    assert_eq!(
        pending().await,
        0,
        "every row written by V309 code is indexed at insert"
    );
    client
        .batch_execute(&format!(
            "UPDATE cirislens.ceg_statements SET identity_key_id = NULL, \
             occurrence_key_id = NULL, index_v = 0; \
             DELETE FROM cirislens.ceg_row_names WHERE role = '{ATTACHED_ROLE}';"
        ))
        .await
        .expect("strip");
    assert!(pending().await > 0, "stripped");

    let engine = Engine::with_signer(signer(), &dsn).await.expect("engine");
    assert_eq!(pending().await, 0, "the open read every statement");
    let named: i64 = client
        .query_one(
            "SELECT count(*) FROM cirislens.ceg_row_names WHERE role = $1",
            &[&ATTACHED_ROLE],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(named, 1, "the attached head is stored as one name");
    verify(
        engine.federation_directory().as_ref(),
        root,
        occurrence,
        attached,
    )
    .await;
    drop(engine);
    fresh_pg::drop_pg(&base, &name).await;
}
