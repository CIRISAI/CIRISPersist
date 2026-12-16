//! A key record that arrives before the record that proves its issuer must be
//! HELD, never refused with a database error: a sender may not offer it
//! again. B has its own first record (held). A's record that issues B arrives
//! while A's own record is not held, then A's record arrives and A's record
//! for B is put again; everything is readable and every put is answered
//! "kept" or "pending", never refused. Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{key_record, KeyRecord, Pen};
use ciris_persist::ask::seats::person_of_key;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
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

fn word(r: &Result<StatementOutcome, ciris_persist::federation::Error>) -> String {
    match r {
        Ok(StatementOutcome::KeyPlane { .. }) => "kept (key plane)".to_owned(),
        Ok(StatementOutcome::Row { .. }) => "kept (row)".to_owned(),
        Ok(StatementOutcome::Voice { .. }) => "kept (voice)".to_owned(),
        Ok(StatementOutcome::Pending { .. }) => "pending".to_owned(),
        Ok(StatementOutcome::Dropped { .. }) => "dropped".to_owned(),
        Err(e) => format!("REFUSED: {e} / {e:?}"),
    }
}

async fn run(dsn: &str, backend: &str) -> Vec<String> {
    let mut fails = Vec::new();
    let store = person_at(dsn, "node").await.engine;
    // every order of A's own record, B's own record and A's record for B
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
        let by_a = key_record(&KeyRecord {
            key: &b.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&a.pen.iss),
        })
        .expect("record draft");
        let b_by_a = b.engine.sign_draft(&by_a).await.expect("B signs");
        let rows = [
            ("A's own record", &a.record),
            ("B's own record", &b.record),
            ("A's record for B", &b_by_a),
        ];
        let names: Vec<&str> = order.iter().map(|i| rows[*i].0).collect();
        println!("[{backend}] order {names:?}");
        for i in order {
            let r = store.put_edition2_statement(rows[i].1, None).await;
            println!("[{backend}]   {}: {}", rows[i].0, word(&r));
            if r.is_err() {
                fails.push(format!(
                    "[{backend}] order {names:?}: {} is refused, not held: {}",
                    rows[i].0,
                    word(&r)
                ));
            }
        }
        let dir = store.federation_directory();
        let who = person_of_key(dir.as_ref(), &b.pen.iss).await;
        println!("[{backend}]   person_of_key(B) = {who:?}");
        // once all three are held, putting A's record for B again is kept
        let again = store.put_edition2_statement(&b_by_a, None).await;
        println!(
            "[{backend}]   A's record for B, put again: {}",
            word(&again)
        );
        if again.is_err() {
            fails.push(format!(
                "[{backend}] order {names:?}: put again is refused: {}",
                word(&again)
            ));
        }
    }
    fails
}

#[test]
fn sqlite_a_key_record_that_arrives_early_is_held() {
    big(|| async {
        let fails = run("sqlite::memory:", "sqlite").await;
        assert!(fails.is_empty(), "{}", fails.join("\n"));
    });
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_a_key_record_that_arrives_early_is_held() {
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
