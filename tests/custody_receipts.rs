//! v62.0.3 — custody receipts and small-file erasure, on BOTH backends.
//!
//! (1) The `custody:ack:v1` draft (`ask::produce::custody_ack`) is judged by
//!     CIRISVerify's row and family check, `here` and `none`; a file with no
//!     blob (its bytes in its row) gets no receipt.
//! (2) The blob gates (`ask::blobs::may_offer_blob` / `may_receive_blob`)
//!     answer the Kernel's `blob` verdicts over a real store: no receipt is
//!     `own_receipt_pending` (sender) / `sender_no_receipt` (receiver); a held
//!     `here` is `go`; a later `none` ends it; a small file is `bytes_in_row`.
//! (3) A small file's withdrawal drops its whole row: the bytes are gone, the
//!     withdrawal stays, and the row offered again is not kept
//!     (`StatementOutcome::Dropped`, CC 3.1.3.4: a deletion duty, not a
//!     refusal).
//!
//! SQLite runs in memory; Postgres runs on `CIRIS_PERSIST_TEST_PG_URL` and is
//! skipped (printed) without it. Each run's instants are fresh, so its rows
//! are new to a shared database.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{file_row_of, may_offer_blob, may_receive_blob, own_receipt};
use ciris_persist::ask::produce::{
    content_withdraw, custody_ack, file_row, found_room, further_voice, ContentFacts, FileAddress,
    FileBody, Founder, Founding, GroupKind, Pen, Receipt, Retraction, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::Digest32;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "custody-receipts").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("custody-receipts-{seed}"),
        Some(Arc::new(mldsa)),
        Some("custody-receipts".into()),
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

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign draft")
}

fn payload(statement: &[u8]) -> Value {
    let Value::Tag(18, inner) = cde::decode(statement).expect("cbor") else {
        panic!("not a statement");
    };
    cde::decode(inner.as_array().unwrap()[2].as_bytes().unwrap()).unwrap()
}

/// CIRISVerify's verdict; anything but Valid fails the test.
fn verdict(what: &str, statement: &[u8], kd: &KeyRecordDirectory) -> Digest32 {
    let ctx = SelectContext {
        act: Some(if payload(statement).get_text("author").is_some() {
            Act::Own
        } else {
            Act::Group
        }),
        ..SelectContext::default()
    };
    match verify_row_in_family_with(statement, kd, &VendoredFamilyModel, &ctx) {
        FamilyVerdict::Valid { row, .. } => row.row_id,
        other => panic!("{what}: Verify says {other:?}"),
    }
}

fn link(to: &str, whole_size: u64) -> LinkFacts<String> {
    LinkFacts {
        attributed: Some(to.to_owned()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size,
    }
}

/// One backend: `dsn` and a base instant that is fresh per run.
async fn run(dsn: &str, base: u64) {
    let a = person(0x91, dsn).await;
    let b = person(0x92, dsn).await;
    let mut kd = KeyRecordDirectory::new();
    for p in [&a, &b] {
        kd.insert(p.record.clone()).expect("record filed");
    }
    let e = &a.engine;
    for p in [&a, &b] {
        e.put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest(base.to_be_bytes()).into();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "receipts",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: base,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(&a, &founded.draft).await;
    let fb = sign(&b, &further_voice(&fa, &b.pen).expect("voice")).await;
    let head = verdict("founding", &fa, &kd);
    e.put_edition2_statement(&fa, None)
        .await
        .expect("founding a");
    e.put_edition2_statement(&fb, None)
        .await
        .expect("founding b");
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: base + 1000,
    };
    let body = FileBody::Public {
        format: "text/plain",
        name: "f.txt",
        codec: None,
    };
    let dir = e.federation_directory();
    let dir = dir.as_ref();

    // ── a blob file and its receipts ──
    let big: Vec<u8> = b"blob bytes "
        .iter()
        .copied()
        .cycle()
        .take(20_000)
        .collect();
    let sha: [u8; 32] = sha2::Sha256::digest(&big).into();
    let digest = format!("sha256:{}", hex::encode(sha));
    let fr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&digest),
            big.len() as u64,
            None,
            &body,
            &facts,
        )
        .unwrap(),
    )
    .await;
    let file = RowId(verdict("file row", &fr, &kd));
    e.put_edition2_statement(&fr, None).await.expect("file row");
    e.put_file_bytes(&file, &big).await.expect("bytes kept");
    let size = big.len() as u64;

    let to_b = link(&b.pen.iss, size);
    let to_a = link(&a.pen.iss, size);
    let offer = |held: bool| may_offer_blob(dir, &a.pen.iss, &b.pen.iss, &sha, &to_b, held);
    let receive = || may_receive_blob(dir, &b.pen.iss, &a.pen.iss, &sha, &to_a);
    assert_eq!(offer(true).await.unwrap().word(), "own_receipt_pending");
    assert_eq!(offer(false).await.unwrap().word(), "bytes_not_held");
    assert_eq!(receive().await.unwrap().word(), "sender_no_receipt");
    assert_eq!(
        may_offer_blob(
            dir,
            &a.pen.iss,
            &b.pen.iss,
            &sha,
            &link(&b.pen.iss, 100),
            true
        )
        .await
        .unwrap()
        .word(),
        "bytes_in_row",
        "a declared whole size of at most 16,384 bytes has no blob"
    );

    // The holder's own `here`, drafted from the held file row, Verify-valid.
    let here = sign(
        &a,
        &own_receipt(
            dir,
            &a.pen,
            &file,
            CustodyState::Here,
            RoomVoice::Public,
            base + 2000,
        )
        .await
        .expect("here draft"),
    )
    .await;
    verdict("custody here", &here, &kd);
    let p = payload(&here);
    assert_eq!(
        p.get_text("custody_state").and_then(Value::as_text),
        Some("here")
    );
    assert_eq!(p.get_text("size").and_then(Value::as_u64), Some(size));
    assert_eq!(
        p.get_text("cohort_scope").and_then(Value::as_text),
        Some("community"),
        "the receipt sits at its content's own scope"
    );
    assert_eq!(
        p.get_text("community_id").and_then(Value::as_text),
        Some(founded.group.as_str())
    );
    e.put_edition2_statement(&here, None)
        .await
        .expect("here kept");
    // Placement (Edge/Server need the `here` wherever the file row reaches):
    // persist's row read places the receipt by its own scope and room, the
    // file row's; a room member receives both.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let here_row = RowId::of_statement(&here).unwrap();
        assert_eq!(
            may_receive(dir, &file, &b.pen.iss).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(
            may_receive(dir, &here_row, &b.pen.iss).await.unwrap(),
            MayReceive::Yes
        );
    }
    assert_eq!(offer(true).await.unwrap().word(), "go");
    assert_eq!(receive().await.unwrap().word(), "go");

    // A later `none` by the same holder ends the receipt.
    let none = custody_ack(
        &a.pen,
        &Receipt {
            file_statement: &fr,
            state: CustodyState::None,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 3000,
        },
    )
    .expect("none draft");
    let none = sign(&a, &none).await;
    verdict("custody none", &none, &kd);
    assert!(
        payload(&none).get_text("size").is_none(),
        "a `none` carries no size"
    );
    e.put_edition2_statement(&none, None)
        .await
        .expect("none kept");
    assert_eq!(offer(true).await.unwrap().word(), "own_receipt_pending");
    assert_eq!(receive().await.unwrap().word(), "sender_no_receipt");

    // ── a small file: bytes in its row, no receipt, erased whole ──
    let small = format!("small file {base}").into_bytes();
    let small_sha: [u8; 32] = sha2::Sha256::digest(&small).into();
    let small_digest = format!("sha256:{}", hex::encode(small_sha));
    let sr = sign(
        &a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&small_digest),
            small.len() as u64,
            Some(&small),
            &body,
            &facts,
        )
        .unwrap(),
    )
    .await;
    let srow = RowId(verdict("small file row", &sr, &kd));
    e.put_edition2_statement(&sr, None)
        .await
        .expect("small file row");
    assert!(
        custody_ack(
            &a.pen,
            &Receipt {
                file_statement: &sr,
                state: CustodyState::Here,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 4000,
            },
        )
        .is_err(),
        "a file whose bytes ride in its row has no blob, so no receipt"
    );
    assert_eq!(
        file_row_of(dir, &srow)
            .await
            .unwrap()
            .unwrap()
            .bytes
            .as_deref(),
        Some(&small[..])
    );
    // Its bytes are answered by digest from its row; asked as a blob, the
    // Kernel answers `bytes_in_row`.
    let backend_bytes = e.file_bytes(&small_sha).await.unwrap();
    assert_eq!(backend_bytes.as_deref(), Some(&small[..]));
    assert_eq!(
        may_offer_blob(
            dir,
            &a.pen.iss,
            &b.pen.iss,
            &small_sha,
            &link(&b.pen.iss, small.len() as u64),
            true
        )
        .await
        .unwrap()
        .word(),
        "bytes_in_row"
    );
    let wd = sign(
        &a,
        &content_withdraw(
            &a.pen,
            &Retraction {
                target_statement: &sr,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 5000,
            },
        )
        .unwrap(),
    )
    .await;
    let wrow = RowId::of_statement(&wd).unwrap();
    e.put_edition2_statement(&wd, None)
        .await
        .expect("withdrawal kept");
    assert!(
        dir.edition2_voices(&srow).await.unwrap().is_empty(),
        "the withdrawn small file's whole row is dropped, its bytes with it"
    );
    assert!(file_row_of(dir, &srow).await.unwrap().is_none());
    assert_eq!(
        e.file_bytes(&small_sha).await.unwrap(),
        None,
        "the bytes are gone"
    );
    assert!(
        !dir.edition2_voices(&wrow).await.unwrap().is_empty(),
        "the withdrawal stays as the record"
    );
    let again = e
        .put_edition2_statement(&sr, None)
        .await
        .expect("an erased file row offered again is not refused");
    assert!(
        matches!(again, StatementOutcome::Dropped { new: false, .. }),
        "an erased file row offered again is not kept (CC 3.1.3.4): {:?}",
        again
    );
    assert!(dir.edition2_voices(&srow).await.unwrap().is_empty());
}

fn fresh_base() -> u64 {
    // Fresh per run (rows are content-addressed): a shared database never
    // holds this run's rows from an earlier run. Kept in the past of the
    // door's clock-skew bound.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    now - 3_600_000
}

#[tokio::test(flavor = "multi_thread")]
async fn custody_receipts_and_small_file_erasure_sqlite() {
    run("sqlite::memory:", fresh_base()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn custody_receipts_and_small_file_erasure_postgres() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("custody_receipts_and_small_file_erasure_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn, fresh_base()).await;
}
