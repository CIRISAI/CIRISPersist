//! v62.0.3 — `person_rows`: the row ids held about one person that a peer may
//! receive, paged by row id (the audience filter is witnessed in
//! `occurrence_plan.rs`, over real device adds).
//!
//! Rows are really signed (a composite test key) and written with
//! `put_edition2_statement`. Run on sqlite and (where
//! `CIRIS_PERSIST_TEST_PG_URL` is set) postgres.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::ask::person::{person_rows, PAGE_MAX};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";
const PERSON_SEED: u8 = 0x31;

async fn engine_on(dsn: &str) -> Engine {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "person-reads".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, dsn)
        .await
        .expect("construct engine")
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn sign(seed: u8, iss: &str, sub: &str, row_type: &str, family: &str, payload: &Value) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, iss, sub, row_type, family, payload, vec![]).expect("sign")
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

fn key_ref(seed: u8) -> String {
    let bytes = sign(
        seed,
        IDENT,
        IDENT,
        "scores",
        "device:label",
        &map(vec![("asserted_at", Value::Uint(1))]),
    );
    ciris_verify_core::edition2::identity_ref(&decode_statement(&bytes).unwrap().kid)
}

/// A row the person authored at `scope`, at `at` ms.
async fn authored(d: &dyn FederationDirectory, at: u64, scope: &str, room: Option<&str>) -> RowId {
    let person = key_ref(PERSON_SEED);
    let mut m = vec![
        ("asserted_at", Value::Uint(at)),
        ("author", t(&person)),
        ("cohort_scope", t(scope)),
    ];
    if let Some(r) = room {
        m.push(("community_id", t(r)));
    }
    put(
        d,
        &sign(
            PERSON_SEED,
            &person,
            &person,
            "scores",
            "chat:general",
            &map(m),
        ),
    )
    .await
}

fn peer() -> String {
    key_ref(0x77)
}

async fn all_pages(
    d: &dyn FederationDirectory,
    who: &str,
    peer: &str,
    limit: usize,
) -> Vec<(Vec<RowId>, Option<RowId>)> {
    let mut pages = Vec::new();
    let mut cursor: Option<RowId> = None;
    loop {
        let page = person_rows(d, &who.to_owned(), &peer.to_owned(), limit, cursor.as_ref())
            .await
            .expect("a page");
        let (ids, next) = (page.rows.iter().map(|r| r.row).collect(), page.next);
        pages.push((ids, next));
        match next {
            Some(n) => cursor = Some(n),
            None => break,
        }
        assert!(pages.len() < 20, "the cursor must end");
    }
    pages
}

async fn paging_and_audience(dsn: &str) {
    // The rows of this fixture are written at the store, below the door, by
    // keys with no provable identity: they are read as stored (62.8.0 reads a
    // row from its proven statements; `tests/voice_of_issuer.rs` witnesses
    // that rule on real identities).
    ciris_persist::ask::voice_gate::fixture_voices_as_stored(async {
        let e = engine_on(dsn).await;
        let d = e.federation_directory();
        let d = d.as_ref();
        let who = key_ref(PERSON_SEED);

        // 600 federation rows the person authored, interleaved with rows the
        // peer is not to receive (a community it is not in, a `self` row).
        let mut held = Vec::new();
        for i in 0..600u64 {
            held.push(authored(d, 3_000 + i, "federation", None).await);
            if i % 50 == 0 {
                authored(d, 9_000 + i, "community", Some("group-not-mine")).await;
                authored(d, 9_500 + i, "self", None).await;
            }
        }
        held.sort();

        let pages = all_pages(d, &who, &peer(), 256).await;
        let sizes: Vec<usize> = pages.iter().map(|(ids, _)| ids.len()).collect();
        assert_eq!(sizes, vec![256, 256, 88], "600 rows page 256/256/88");
        assert_eq!(pages[0].1, pages[0].0.last().copied());
        assert_eq!(pages[1].1, pages[1].0.last().copied());
        assert_eq!(pages[2].1, None, "the last page has no next cursor");
        let got: Vec<RowId> = pages.iter().flat_map(|(ids, _)| ids.clone()).collect();
        assert_eq!(got, held, "stable row-id order, nothing doubled or lost");

        // The limit is capped at the page maximum.
        let big = person_rows(d, &who, &peer(), 10_000, None).await.unwrap();
        assert_eq!(big.rows.len(), PAGE_MAX);
        // A repeat is the same page.
        let again = person_rows(d, &who, &peer(), 256, None).await.unwrap();
        let again: Vec<RowId> = again.rows.iter().map(|r| r.row).collect();
        assert_eq!(again, pages[0].0);
        // A smaller page resumes exactly where it stopped.
        let small = all_pages(d, &who, &peer(), 100).await;
        let got: Vec<RowId> = small.iter().flat_map(|(ids, _)| ids.clone()).collect();
        assert_eq!(got, held);

        // Another person's rows are not in it.
        let stranger = key_ref(0x32);
        assert!(person_rows(d, &stranger, &peer(), 256, None)
            .await
            .unwrap()
            .rows
            .is_empty());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn person_rows_pages_by_row_id_sqlite() {
    paging_and_audience("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn person_rows_pages_by_row_id_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    paging_and_audience(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

// ---- the plan: both sides of the page read are index searches -----------------

#[tokio::test(flavor = "multi_thread")]
async fn the_page_read_uses_both_key_indexes_on_sqlite() {
    use ciris_persist::federation::edition2::store::ROWS_OF_KEY_SQLITE;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("plan.db");
    let dsn = format!("sqlite:///{}", path.display());
    let _e = engine_on(&dsn).await;
    let conn = rusqlite::Connection::open(&path).expect("open the file");
    let mut st = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {ROWS_OF_KEY_SQLITE}"))
        .expect("explain");
    let plan: Vec<String> = st
        .query_map(rusqlite::params!["k", Vec::<u8>::new(), 256], |r| {
            r.get::<_, String>(3)
        })
        .expect("plan")
        .map(Result::unwrap)
        .collect();
    println!("SQLITE PLAN {plan:?}");
    for (index, col) in [
        ("ceg_statements_author_row", "author=?"),
        ("ceg_statements_sub_row", "sub=?"),
    ] {
        assert!(
            plan.iter().any(|d| d.contains(index)
                && d.contains("COVERING INDEX")
                && d.contains(col)
                && d.contains("row_id>?")),
            "{index} answers its side as a covering range search: {plan:?}"
        );
    }
    assert!(
        !plan.iter().any(|d| d.starts_with("SCAN ceg_statements")),
        "no table scan: {plan:?}"
    );
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn the_page_read_uses_both_key_indexes_on_postgres() {
    use ciris_persist::federation::edition2::store::ROWS_OF_KEY_POSTGRES;
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let _e = engine_on(&dsn).await; // runs the migrations
    let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(conn);
    // A table this small is seq-scanned whatever the indexes are; the question
    // is whether the indexes CAN answer, so seq scans are off.
    client
        .batch_execute("SET enable_seqscan = off")
        .await
        .expect("set");
    let sql = ROWS_OF_KEY_POSTGRES
        .replace("$1", "'k'")
        .replace("$2", "'\\x'::bytea")
        .replace("$3", "256");
    let rows = client
        .query(&format!("EXPLAIN {sql}"), &[])
        .await
        .expect("explain");
    let plan: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
    println!("PG PLAN {plan:?}");
    for index in ["ceg_statements_author_row", "ceg_statements_sub_row"] {
        assert!(
            plan.iter().any(|l| l.contains(index)),
            "{index} answers its side: {plan:?}"
        );
    }
    drop(client);
    fresh_pg::drop_pg(&base, &name).await;
}

// ---- existence is not revealed: an unknown identity reads as a self-only one --

/// A stranger peer asks `person_rows` of an identity never held, and of one
/// held only as itself (a key record, no devices, no rows): the same answer,
/// the key record apart; neither errors or waits.
async fn existence_is_not_revealed(dsn: &str) {
    use ciris_persist::federation::edition2::emit::key_record_draft;
    use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
    let e = engine_on(dsn).await;
    let b_signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x91; 32]),
        "person-reads-b".into(),
        Some(Arc::new(
            ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x91; 32], "person-reads")
                .unwrap(),
        )),
        Some("person-reads".into()),
    ));
    let b_engine = Engine::with_signer_pre_genesis(b_signer.clone(), "sqlite::memory:")
        .await
        .expect("b's engine");
    let (_, b_iss) = signer_identity(&b_signer).await.expect("identity");
    let key = composite_public_key(&b_signer).await.expect("key");
    let draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = b_engine.sign_draft(&draft).await.expect("sign");
    let unknown = key_ref(0x92);
    let stranger = peer();
    // Never held: Ok, no rows, no cursor.
    let none = e
        .person_rows(&unknown, &stranger, 256, None)
        .await
        .expect("an unknown identity is not an error");
    assert!(none.rows.is_empty() && none.next.is_none());
    // Held only as itself: its key record (the federation row) and nothing else.
    let rec_id = e
        .put_edition2_statement(&record, None)
        .await
        .map(|_| RowId::of_statement(&record).unwrap())
        .expect("record");
    let page = e
        .person_rows(&b_iss, &stranger, 256, None)
        .await
        .expect("a self-only identity is not an error");
    assert_eq!(page.next, None);
    let ids: Vec<RowId> = page.rows.iter().map(|r| r.row).collect();
    assert_eq!(ids, vec![rec_id], "only the key record");
    // And the unknown one is still the empty answer.
    let again = e.person_rows(&unknown, &stranger, 256, None).await.unwrap();
    assert!(again.rows.is_empty() && again.next.is_none());
    assert_eq!(
        again.work, none.work,
        "holding another identity's record adds no work for an unknown one"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn person_rows_does_not_reveal_existence_sqlite() {
    existence_is_not_revealed("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn person_rows_does_not_reveal_existence_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    existence_is_not_revealed(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
