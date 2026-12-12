//! v62.8 -- a statement that is not proven is not proven again on every read.
//!
//! One test in this binary, so the process-wide counters are its own. A row
//! signed by a key that is not a key of its `iss` is read twice with no
//! key-plane change between: the second read runs no new proof.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::claims::config_value;
use ciris_persist::ask::counters::counters;
use ciris_persist::ask::produce::{config_set, ClaimScope, ConfigSet, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "voice-memo").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("voice-memo-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("voice-memo".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

async fn body(dsn: &str) {
    let n = person(dsn).await;
    let s = person(dsn).await;
    let store = n.engine.clone();
    for p in [&n, &s] {
        store
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let v9 = Value::Map(vec![(Value::Text("level".into()), Value::Uint(9))]);
    let forged = Pen {
        kid: s.pen.kid,
        iss: n.pen.iss.clone(),
    };
    let d = config_set(
        &forged,
        &ConfigSet {
            node: &n.pen.iss,
            key: "load",
            value: &v9,
            scope: ClaimScope::SelfCollective,
            head: None,
            replaces: None,
            asserted_at_ms: 3_000,
        },
    )
    .expect("forged draft");
    let st = s.engine.sign_draft(&d).await.expect("sign");
    store
        .put_edition2_statement(&st, None)
        .await
        .expect("the door keeps it");
    let dir = store.federation_directory();
    let read = || async {
        let r = config_value(dir.as_ref(), &n.pen.iss, "load").await;
        println!("read [{dsn}]: {r:?}");
    };
    read().await;
    let c1 = counters();
    assert!(c1.proofs_run > 0, "the first read ran proofs: {c1:?}");
    read().await;
    let c2 = counters();
    assert_eq!(
        c2.proofs_run, c1.proofs_run,
        "the second read of the same rows, no key-plane change between, ran no new proof: {c1:?} {c2:?}"
    );
    assert!(
        c2.proof_memo_hits > c1.proof_memo_hits,
        "the second read was answered from the memo: {c1:?} {c2:?}"
    );
}

#[test]
fn a_second_read_runs_no_new_proof() {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(64 << 20)
                .build()
                .expect("runtime")
                .block_on(async {
                    body("sqlite::memory:").await;
                    #[cfg(feature = "postgres")]
                    if let Some((dsn, base, name)) = fresh_pg::fresh_pg().await {
                        body(&dsn).await;
                        fresh_pg::drop_pg(&base, &name).await;
                    }
                });
        })
        .expect("thread")
        .join()
        .expect("the test body");
}
