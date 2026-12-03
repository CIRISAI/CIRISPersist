//! v62.0.3 (smalls) — `ask::blobs::gather` reads the rooms of the file rows
//! a blob request NAMES, not every room any file row of the store names.
//!
//! A node holds a file in each of two rooms. A request for either blob reads
//! ONE room (its own); before the narrowing it concluded both. The gate's
//! answer is unchanged.
//!
//! Both backends; Postgres on `CIRIS_PERSIST_TEST_PG_URL`, skipped without it.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{may_offer_blob, rooms_read_for};
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, Pen, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "gather-rooms").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("gather-rooms-{seed}"),
        Some(Arc::new(mldsa)),
        Some("gather-rooms".into()),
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

/// A room of `a` and `b` founded at `at`; `counted` puts `b`'s voice too.
/// Returns the group and its head. A room not counted holds `a`'s voice only.
async fn room(a: &Person, b: &Person, at: u64, counted: bool) -> (String, Digest32) {
    let mut kd = KeyRecordDirectory::new();
    for p in [a, b] {
        kd.insert(p.record.clone()).expect("record filed");
    }
    let founders: Vec<Founder> = [a, b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest((at ^ 0x6A6A).to_be_bytes()).into();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "gather",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: at,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fa = sign(a, &founded.draft).await;
    let head = verdict("founding", &fa, &kd);
    a.engine
        .put_edition2_statement(&fa, None)
        .await
        .expect("fa");
    if counted {
        let fb = sign(b, &further_voice(&fa, &b.pen).expect("voice")).await;
        a.engine
            .put_edition2_statement(&fb, None)
            .await
            .expect("fb");
    }
    (founded.group, head)
}

/// `a`'s blob file row in the room: its digest.
async fn blob_in(a: &Person, group: &str, head: &Digest32, at: u64, tag: &str) -> [u8; 32] {
    let big: Vec<u8> = format!("{tag} {at} ").into_bytes().repeat(3000);
    let sha: [u8; 32] = sha2::Sha256::digest(&big).into();
    let fr = sign(
        a,
        &file_row(
            &a.pen,
            FileAddress::Digest(&format!("sha256:{}", hex::encode(sha))),
            big.len() as u64,
            None,
            &FileBody::Public {
                format: "text/plain",
                name: "f.txt",
                codec: None,
            },
            &ContentFacts {
                kind: GroupKind::Community,
                group,
                head,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Public,
                asserted_at_ms: at,
            },
        )
        .unwrap()
        .draft,
    )
    .await;
    a.engine
        .put_edition2_statement(&fr, None)
        .await
        .expect("file row");
    sha
}

async fn run(dsn: &str, base: u64) {
    let a = person(0xC1, dsn).await;
    let b = person(0xC2, dsn).await;
    for p in [&a, &b] {
        a.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let (g1, h1) = room(&a, &b, base, true).await;
    let (g2, h2) = room(&a, &b, base + 7, false).await;
    let sha1 = blob_in(&a, &g1, &h1, base + 100, "counted room").await;
    let sha2 = blob_in(&a, &g2, &h2, base + 200, "waiting room").await;
    let dir = a.engine.federation_directory();
    let dir = dir.as_ref();
    let size = 3000 * 20;
    let to_b = link(&b.pen.iss, size);

    // The request for a blob reads the room of the file rows it names, and
    // no other room the store's file rows name.
    assert_eq!(
        rooms_read_for(dir, &sha1).await.expect("rooms read"),
        1,
        "the unrelated room is not concluded for a request that does not name it"
    );
    assert_eq!(rooms_read_for(dir, &sha2).await.expect("rooms read"), 1);
    assert_eq!(
        rooms_read_for(dir, &[0x77; 32]).await.expect("rooms read"),
        0,
        "a digest no file row names reads no room"
    );
    // The answer is unchanged.
    let v = may_offer_blob(dir, &a.pen.iss, &b.pen.iss, &sha1, &to_b, true)
        .await
        .expect("the gate answers");
    assert_eq!(v.word(), "own_receipt_pending");
}

fn fresh_base() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    now - 3_600_000
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unrelated_waiting_room_is_not_read_sqlite() {
    run("sqlite::memory:", fresh_base()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unrelated_waiting_room_is_not_read_postgres() {
    let Ok(base) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("an_unrelated_waiting_room_is_not_read_postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let name = format!("t_{}", uuid::Uuid::new_v4().simple());
    let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    client
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await
        .expect("create db");
    let (head, _) = base.rsplit_once('/').expect("a DSN with a database");
    run(&format!("{head}/{name}"), fresh_base()).await;
    let _ = client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await;
}
