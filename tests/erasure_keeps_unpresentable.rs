//! v63.4.0 (CC 3.1.3.3) -- a row at a withdrawn file's digest that cannot be
//! read yet keeps nothing: the withdrawal cuts the bytes. Once the row reads,
//! the bytes are kept for it again, and its own withdrawal cuts them.

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    content_withdraw, file_row, found_room, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "kept-row").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("kept-row-{seed}"),
        Some(Arc::new(mldsa)),
        Some("kept-row".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        record,
    }
}

/// A row at the same digest that cannot be presented yet keeps the bytes; once
/// it is presented and withdrawn too, the bytes go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_that_cannot_be_read_yet_keeps_no_bytes() {
    let home = tempfile::tempdir().expect("home");
    let dsn = format!("sqlite:///{}", home.path().join("node.db").display());
    let signers = tempfile::tempdir().expect("signers");
    let sdsn = format!("sqlite:///{}", signers.path().join("s.db").display());
    body(&dsn, &sdsn).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_that_cannot_be_read_yet_keeps_no_bytes_on_postgres() {
    let Some(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok() else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let (admin, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect to the base test database");
    tokio::spawn(conn);
    let cut = base.rfind('/').expect("dsn has a database");
    let mut names = Vec::new();
    let mut dsns = Vec::new();
    for _ in 0..2 {
        let name = format!("ciris_keptrow_{}", uuid::Uuid::new_v4().simple());
        admin
            .batch_execute(&format!(r#"CREATE DATABASE "{name}""#))
            .await
            .expect("create");
        dsns.push(format!("{}/{name}", &base[..cut]));
        names.push(name);
    }
    let outcome = tokio::task::LocalSet::new()
        .run_until({
            let (d, s) = (dsns[0].clone(), dsns[1].clone());
            async move { tokio::task::spawn_local(async move { body(&d, &s).await }).await }
        })
        .await;
    for name in names {
        let _ = admin
            .batch_execute(&format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#))
            .await;
    }
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

async fn body(dsn: &str, sdsn: &str) {
    let a = person(0xE1, sdsn).await;
    let c = person(0xE2, sdsn).await;
    let n = person(0xE3, dsn).await;
    n.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    let e = &n.engine;
    e.put_edition2_statement(&a.record, None)
        .await
        .expect("a's record");
    let founders = vec![Founder {
        key: a.pen.iss.clone(),
        role: None,
    }];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "kept row",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[9; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = a.engine.sign_draft(&founded.draft).await.expect("a signs");
    let head = RowId::of_statement(&fa).unwrap().0;
    e.put_edition2_statement(&fa, None).await.expect("founding");
    let facts = |at| ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f",
        codec: None,
    };
    let mut bytes = b"KEPT-ROW-BYTES".to_vec();
    bytes.resize(64 * 1024, b'.');
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let digest = format!("sha256:{}", hex::encode(sha));
    let draft = |by: &Pen, at| {
        file_row(
            by,
            FileAddress::Digest(&digest),
            bytes.len() as u64,
            None,
            &body,
            &facts(at),
        )
        .expect("file row")
    };
    let first = a
        .engine
        .sign_blind_draft(&draft(&a.pen, 2000))
        .await
        .expect("signs");
    e.put_edition2_statement(&first, None)
        .await
        .expect("first row");
    let first_row = RowId::of_statement(&first).unwrap();
    e.put_file_bytes(&first_row, &bytes)
        .await
        .expect("bytes kept");
    // Another row states the same digest; its signer's key record is never
    // put here, so it cannot be presented.
    let second = c
        .engine
        .sign_blind_draft(&draft(&c.pen, 2100))
        .await
        .expect("signs");
    e.put_edition2_statement(&second, None)
        .await
        .expect("the second row is held");
    let withdraw = |by: &Person, target: &[u8], at| {
        content_withdraw(
            &by.pen,
            &Retraction {
                target_statement: target,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .expect("withdraw draft")
    };
    let w1 = a
        .engine
        .sign_draft(&withdraw(&a, &first, 3000))
        .await
        .expect("signs");
    e.put_edition2_statement(&w1, None)
        .await
        .expect("first withdrawal");
    let cut = || async { e.file_bytes(&sha).await.unwrap().is_none() };
    assert!(cut().await, "a row that cannot be read yet keeps nothing");
    // The missing key record arrives: the row reads, and its bytes are kept.
    e.put_edition2_statement(&c.record, None)
        .await
        .expect("c's record");
    let row = RowId::of_statement(&second).expect("row");
    e.put_file_bytes(&row, &bytes).await.expect("fetched again");
    assert!(!cut().await, "kept for the row that reads");
    let w2 = c
        .engine
        .sign_draft(&withdraw(&c, &second, 3100))
        .await
        .expect("signs");
    e.put_edition2_statement(&w2, None)
        .await
        .expect("second withdrawal");
    let _ = e.withdrawal_sweep().await.expect("sweep");
    assert!(
        e.file_bytes(&sha).await.unwrap().is_none(),
        "with every row at the digest withdrawn, the bytes are cut"
    );
}
