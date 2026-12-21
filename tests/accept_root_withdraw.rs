//! v62.9.0 — `ask::produce::accept_root_withdraw` drafts the `withdraws` that
//! retracts a held `trust:accepts:v1` acceptance. The statement door lands it,
//! and the node's root reader (`accord_root::node_reader`) no longer counts
//! the withdrawn edge. A withdraw by another key is refused by the producer,
//! and a forged one does not retire the edge. On sqlite, and on postgres when
//! `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::{
    acceptances_signed, ever_accepted, live_acceptances, node_reader,
};
use ciris_persist::ask::produce::{accept_root, accept_root_withdraw, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: [u8; 32], dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "root-wd").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("root-wd-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("root-wd".into()),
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

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn acks(p: &Person) -> usize {
    let dir = p.engine.federation_directory();
    node_reader(dir.as_ref(), &p.pen.iss)
        .await
        .expect("reader")
        .map_or(0, |r| r.acks.len())
}

async fn run(dsn: &str, seeds: [[u8; 32]; 2]) {
    let p = person(seeds[0], dsn).await;
    let other = person(seeds[1], dsn).await;
    let e = &p.engine;
    e.put_edition2_statement(&p.record, None)
        .await
        .expect("key record kept");
    e.put_edition2_statement(&other.record, None)
        .await
        .expect("other key record kept");
    let at = now_ms() - 120_000;
    // The head an acceptance names is the node's anchored bundle, imported
    // here: held (a past naming a row not held waits, and a
    // withdrawal of it waits with it), and the one head a new edge attaches
    // with nothing else held (v63.3.0, CC 3.2 T4a).
    ciris_persist::federation::edition2::genesis::import_baked_genesis(
        e.federation_directory().as_ref(),
    )
    .await
    .expect("the baked genesis is imported");
    // The lineage name the producer uses for the anchored head before the
    // bundle is held is the baked bundle's own.
    let held = ciris_persist::federation::edition2::genesis::genesis_in_force(
        e.federation_directory().as_ref(),
    )
    .await
    .expect("in force");
    assert!(
        held.valid.iter().any(|b| hex::encode(b.object_id)
            == ciris_persist::federation::edition2::genesis::BAKED_GENESIS_OBJECT_ID
            && b.family_key_id
                == ciris_persist::federation::edition2::genesis::BAKED_GENESIS_FAMILY_KEY_ID),
        "BAKED_GENESIS_FAMILY_KEY_ID is the baked bundle's lineage"
    );
    let mut head = [0u8; 32];
    hex::decode_to_slice(
        ciris_persist::federation::edition2::genesis::BAKED_GENESIS_OBJECT_ID,
        &mut head,
    )
    .expect("the anchor's id");

    // 1. Accept a root: the reader counts the acknowledged head.
    let acc = accept_root(
        &p.pen,
        "root-family-key",
        Some(&head),
        &[],
        at,
        &BindingScope::SelfScope,
    )
    .expect("acceptance draft");
    let acc_st = e.sign_draft(&acc).await.unwrap();
    e.put_edition2_statement(&acc_st, None)
        .await
        .expect("acceptance lands");
    assert_eq!(acks(&p).await, 1, "the accepted root is counted");
    let dir = e.federation_directory();
    let live = live_acceptances(dir.as_ref(), &p.pen.iss).await.unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].root, "root-family-key");
    assert_eq!(live[0].statement, acc_st, "the held statement bytes");
    let signed = acceptances_signed(dir.as_ref(), &p.pen.iss).await.unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].root, "root-family-key");
    assert!(!signed[0].withdrawn, "a live acceptance is not withdrawn");
    assert!(ever_accepted(dir.as_ref(), &p.pen.iss, "root-family-key")
        .await
        .unwrap());

    // 2. Another key's withdraw is refused by the producer.
    let err = accept_root_withdraw(&other.pen, &acc_st, at + 30_000)
        .expect_err("a stranger cannot withdraw it");
    assert!(err.to_string().contains("author"), "{err}");
    // A statement that is no acceptance is refused.
    assert!(accept_root_withdraw(&p.pen, &p.record, at + 30_000).is_err());

    // 3. A withdraw forged past the producer (the stranger's key, the author's
    //    name) does not retire the edge.
    let forged_pen = Pen {
        kid: other.pen.kid,
        iss: p.pen.iss.clone(),
    };
    let forged = accept_root_withdraw(&forged_pen, &acc_st, at + 30_000).expect("forged draft");
    let forged_st = other.engine.sign_draft(&forged).await.unwrap();
    let r = e.put_edition2_statement(&forged_st, None).await;
    // The door may refuse it or keep it as a statement no one's voice; either
    // way the edge is not retired.
    // Observed: the door keeps it as `Pending` (nothing in the typed table);
    // it is no voice of the author, so the edge stands.
    assert!(
        matches!(r, Ok(StatementOutcome::Pending { .. })),
        "forged withdraw: {r:?}"
    );
    assert_eq!(acks(&p).await, 1, "a forged withdraw retires nothing");

    // 4. The author's withdraw lands and the root is no longer counted.
    // The held statement a route would read feeds the producer.
    let live = live_acceptances(dir.as_ref(), &p.pen.iss).await.unwrap();
    let wd = accept_root_withdraw(&p.pen, &live[0].statement, at + 60_000).expect("withdraw draft");
    let wd_st = e.sign_draft(&wd).await.unwrap();
    let landed = e
        .put_edition2_statement(&wd_st, None)
        .await
        .expect("withdraw lands");
    let n = acks(&p).await;
    assert_eq!(
        n, 0,
        "panicked-detail a withdrawn acceptance is counted: {n}; the withdraw: {landed:?}"
    );
    assert!(live_acceptances(dir.as_ref(), &p.pen.iss)
        .await
        .unwrap()
        .is_empty());
    // 5. Withdrawn, the acceptance is still one the author signed.
    let signed = acceptances_signed(dir.as_ref(), &p.pen.iss).await.unwrap();
    assert_eq!(signed.len(), 1, "a withdrawn acceptance is still listed");
    assert!(signed[0].withdrawn, "and marked withdrawn");
    assert!(ever_accepted(dir.as_ref(), &p.pen.iss, "root-family-key")
        .await
        .unwrap());
    assert!(!ever_accepted(dir.as_ref(), &p.pen.iss, "another-root")
        .await
        .unwrap());
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_withdrawn_acceptance_is_no_longer_counted() {
    run("sqlite::memory:", [[0x71; 32], [0x72; 32]]).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_withdrawn_acceptance_is_no_longer_counted() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let mut a = [0u8; 32];
    a.copy_from_slice(&uuid::Uuid::new_v4().as_bytes().repeat(2));
    let mut b = [0u8; 32];
    b.copy_from_slice(&uuid::Uuid::new_v4().as_bytes().repeat(2));
    run(&dsn, [a, b]).await;
    fresh_pg::drop_pg(&base, &name).await;
}
