//! v62.0.5 — **the erasure floor, on disk** (CC 2.6.1.10, CC 6.1.5; the
//! witness CIRISServer's `tests/erasure_floor_v62.rs` measured against
//! v62.0.4, ported onto persist's own doors).
//!
//! A withdrawal erases three ways at a node that is not the signer:
//!
//! - a chat row keeps its statement and loses its disclosures (the blinded
//!   text);
//! - a small file (bytes in the row) is dropped whole;
//! - a large file keeps its row and loses its blob.
//!
//! v62.0.4 answered every read clean and still left the chat text and the
//! small file's bytes in `-wal`, and the main file's freed pages would have
//! kept them after a checkpoint. The claim is MEASURED: every file under the
//! store's directory is scanned for each payload's unique marker, first to
//! show the scan finds them (or it measures nothing), then after the
//! withdrawals to show it finds none.
//!
//! SQLite only: Postgres keeps dead tuples until VACUUM and old images in its
//! WAL and archives, which is a deployment matter (CHANGELOG, 62.0.5).

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    content_row, content_withdraw, file_row, found_room, further_voice, ContentFacts, FileAddress,
    FileBody, Founder, Founding, GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::path::Path;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "erasure-floor").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("erasure-floor-{seed}"),
        Some(Arc::new(mldsa)),
        Some("erasure-floor".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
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

/// Every (file, marker) under `root` where the marker's bytes still stand.
fn found_on_disk(root: &Path, marks: &[Vec<u8>]) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            for m in marks {
                if bytes.windows(m.len()).any(|w| w == m.as_slice()) {
                    hits.push((
                        p.display().to_string(),
                        String::from_utf8_lossy(m).into_owned(),
                    ));
                }
            }
        }
    }
    hits
}

fn fresh_base() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    now - 3_600_000
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_leaves_nothing_of_the_withdrawn_on_disk() {
    let home = tempfile::tempdir().expect("home");
    let dsn = format!("sqlite:///{}", home.path().join("node.db").display());
    let signers = tempfile::tempdir().expect("signers' stores");
    let sdsn = format!("sqlite:///{}", signers.path().join("s.db").display());
    let base = fresh_base();
    let tag = format!("{base:x}");
    let mark = |what: &str| format!("ERASED-{tag}-{what}").into_bytes();
    let (chat_m, small_m, large_m) = (mark("chat"), mark("small"), mark("large"));
    // A file's `name` is a blind member (CC 2.6.1.10): minted as a
    // disclosure and held on the bytes plane, cut with its row.
    let (small_name_m, large_name_m) = (mark("small-name"), mark("large-name"));

    // `a` writes, `b` co-founds; the node `n` that erases signs none of it
    // (CC 2.4.1.1: the signer's own copy is kept at self).
    let a = person(0xF1, &sdsn).await;
    let b = person(0xF2, &sdsn).await;
    let n = person(0xF3, &dsn).await;
    let e = &n.engine;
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
    let nonce: [u8; 32] = sha2::Sha256::digest(tag.as_bytes()).into();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "erasure floor",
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
    let fa = a.engine.sign_draft(&founded.draft).await.expect("a signs");
    let fb = b
        .engine
        .sign_draft(&further_voice(&fa, &b.pen).expect("voice"))
        .await
        .expect("b signs");
    let head = RowId::of_statement(&fa).unwrap().0;
    e.put_edition2_statement(&fa, None).await.expect("fa");
    e.put_edition2_statement(&fb, None).await.expect("fb");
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
    let small_name = String::from_utf8(small_name_m.clone()).unwrap();
    let large_name = String::from_utf8(large_name_m.clone()).unwrap();
    let body = |name| FileBody::Public {
        format: "application/octet-stream",
        name,
        codec: None,
    };

    // The chat row, its text blind and presented.
    let text = String::from_utf8(chat_m.clone()).unwrap();
    let msg = Value::Map(vec![
        (Value::Text("n".into()), Value::Uint(1)),
        (Value::Text("text".into()), Value::Text(text)),
    ]);
    let chat_d = content_row(&a.pen, "chat:message:v1", &msg, &facts(base + 1000)).expect("chat");
    let chat = a.engine.sign_blind_draft(&chat_d).await.expect("signs");
    e.put_edition2_statement(&chat, None).await.expect("chat");

    // A small file: bytes in its row, its name blind, and (as a host's
    // put-file does) its bytes also offered at their digest.
    let mut small = small_m.clone();
    small.extend_from_slice(b" a small file");
    let small_digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&small)));
    let small_d = file_row(
        &a.pen,
        FileAddress::Digest(&small_digest),
        small.len() as u64,
        Some(&small),
        &body(&small_name),
        &facts(base + 2000),
    )
    .expect("small file");
    let small_st = a.engine.sign_blind_draft(&small_d).await.expect("signs");
    let small_row = RowId::of_statement(&small_st).unwrap();
    e.put_edition2_statement(&small_st, None)
        .await
        .expect("small file");
    e.put_file_bytes(&small_row, &small)
        .await
        .expect("small bytes offered");

    // A large file: its bytes on the blob plane.
    let mut large = large_m.clone();
    large.resize(64 * 1024, b'.');
    let large_digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&large)));
    let large_d = file_row(
        &a.pen,
        FileAddress::Digest(&large_digest),
        large.len() as u64,
        None,
        &body(&large_name),
        &facts(base + 3000),
    )
    .expect("large file");
    let large_st = a.engine.sign_blind_draft(&large_d).await.expect("signs");
    let large_row = RowId::of_statement(&large_st).unwrap();
    e.put_edition2_statement(&large_st, None)
        .await
        .expect("large file");
    e.put_file_bytes(&large_row, &large)
        .await
        .expect("large bytes kept");

    // Before: the scan finds what it looks for.
    let all = [
        chat_m.clone(),
        small_m.clone(),
        small_name_m.clone(),
        large_m.clone(),
        large_name_m.clone(),
    ];
    let before = found_on_disk(home.path(), &all);
    for m in &all {
        assert!(
            before.iter().any(|(_, s)| s.as_bytes() == m.as_slice()),
            "the scan finds {} before the withdrawal, or it measures nothing: {before:?}",
            String::from_utf8_lossy(m)
        );
    }

    // The author withdraws each, and each erasure clears its own bytes off
    // the disk before the next one runs: a later erasure's truncation would
    // otherwise sweep an earlier door's leftovers and hide it.
    let steps = [
        (&chat, vec![chat_m.clone()]),
        (&small_st, vec![small_m.clone(), small_name_m.clone()]),
        (&large_st, vec![large_m.clone(), large_name_m.clone()]),
    ];
    for (i, (target, m)) in steps.into_iter().enumerate() {
        let w = content_withdraw(
            &a.pen,
            &Retraction {
                target_statement: target,
                head: &head,
                voice: RoomVoice::Public,
                asserted_at_ms: base + 5000 + i as u64,
            },
        )
        .expect("withdraw draft");
        let w = a.engine.sign_draft(&w).await.expect("signs");
        e.put_edition2_statement(&w, None)
            .await
            .expect("withdrawal kept");
        let left = found_on_disk(home.path(), &m);
        assert!(
            left.is_empty(),
            "step {i} still stands on disk after its own withdrawal: {left:#?}"
        );
    }
    assert!(
        e.file_bytes(&sha2::Sha256::digest(&large).into())
            .await
            .unwrap()
            .is_none(),
        "the large file's bytes are cut"
    );

    // On disk: nothing of the withdrawn, in any file under the home.
    let after = found_on_disk(home.path(), &all);
    assert!(
        after.is_empty(),
        "withdrawn content still stands on disk: {after:#?}"
    );
    assert!(
        !e.sqlite_backend().expect("sqlite").erasure_floor_pending(),
        "no truncation is owed"
    );
}
