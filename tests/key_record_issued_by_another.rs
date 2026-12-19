//! A device key holds its own first record and one its person issued for it
//! (signed by the device itself, `iss` the person, `author` the person). Only
//! the record the key issued for itself is a first record of its own list: in
//! every arrival order the pair reads. Two first records the key issued for
//! itself are ONE founding (the Constitution, 2026-12-18): each reads as a
//! single record does. Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{key_record, KeyRecord, Pen};
use ciris_persist::ask::seats::row_reading;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

/// One key with an engine of its own (used to sign only) and its record.
struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn person_at(dsn: &str, ty: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "table").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("table-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("table".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
        key,
    }
}

fn record_of(p: &Person, at: u64, issuer: Option<&str>) -> Draft {
    key_record(&KeyRecord {
        key: &p.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer,
    })
    .expect("record draft")
}

/// What the seat lane reads of a key's own first record: concluded or not.
async fn reading_of(store: &Engine, record: &[u8]) -> String {
    let id = RowId::of_statement(record).expect("row id");
    let dir = store.federation_directory();
    format!("{:?}", row_reading(dir.as_ref(), &id).await)
}

async fn run(dsn: &str, backend: &str) -> Vec<String> {
    let mut fails = Vec::new();
    let store = person_at(dsn, "node").await.engine;
    // The reading of a key's own first record with nothing beside it.
    let alone = person_at("sqlite::memory:", "user").await;
    store
        .put_edition2_statement(&alone.record, None)
        .await
        .expect("held");
    let base = reading_of(&store, &alone.record).await;
    println!("[{backend}] a key's own first record alone reads {base}");
    for order in [
        [0usize, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let a = person_at("sqlite::memory:", "user").await;
        let b = person_at("sqlite::memory:", "user").await;
        let by_a = b
            .engine
            .sign_draft(&record_of(&b, 1_000, Some(&a.pen.iss)))
            .await
            .expect("B signs the record A issues");
        let rows = [&a.record, &b.record, &by_a];
        for i in order {
            if let Err(e) = store.put_edition2_statement(rows[i], None).await {
                fails.push(format!("[{backend}] order {order:?}: put {i} refused: {e}"));
            }
        }
        let got = reading_of(&store, &b.record).await;
        println!("[{backend}] order {order:?}: B's own record reads {got}");
        if got != base {
            fails.push(format!(
                "[{backend}] order {order:?}: with an issued record beside it B's own record reads {got}, alone it reads {base}"
            ));
        }
    }
    // Two first records the key issued for itself (typed user, no room,
    // asserted at different instants): ONE founding, so each reads as the
    // single record does (the Constitution, 2026-12-18; before 63.2.1 both
    // were undecided).
    let b = person_at("sqlite::memory:", "user").await;
    let second = b
        .engine
        .sign_draft(&record_of(&b, 2_000, None))
        .await
        .expect("B signs a second own record");
    for st in [&b.record, &second] {
        if let Err(e) = store.put_edition2_statement(st, None).await {
            fails.push(format!("[{backend}] two own records: put refused: {e}"));
        }
    }
    let first = reading_of(&store, &b.record).await;
    let later = reading_of(&store, &second).await;
    println!("[{backend}] two own first records read {first} and {later}; one alone reads {base}");
    if first != base || later != base {
        fails.push(format!(
            "[{backend}] two own first records read {first} / {later}, one alone reads {base}: they are one founding"
        ));
    }
    fails
}

#[test]
fn sqlite_a_record_issued_by_another_key_is_no_second_first_record() {
    big(|| async {
        let fails = run("sqlite::memory:", "sqlite").await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_record_issued_by_another_key_is_no_second_first_record() {
    big(|| async {
        let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let fails = run(&dsn, "postgres").await;
        fresh_pg::drop_pg(&base, &name).await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}
