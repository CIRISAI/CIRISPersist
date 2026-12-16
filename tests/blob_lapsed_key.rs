//! v63.2.0 — the blob gates ask the kernel's `key_end::retained` whether a
//! file row has lapsed: a file row whose signer key ended, with no live row
//! having it in its past, has its bytes refused; one whose key is live still
//! moves. Both backends.

#![cfg(all(feature = "sqlite", feature = "postgres"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::blobs::{may_offer_blob, may_receive_blob, own_receipt};
use ciris_persist::ask::produce::{
    file_row, found_room, further_voice, ContentFacts, FileAddress, FileBody, Founder, Founding,
    GroupKind, Pen, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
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

/// A person whose key record runs from `from`, with no end.
async fn person(seed: u8, dsn: &str, from: u64) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "blob-lapsed").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("blob-lapsed-{seed}"),
        Some(Arc::new(mldsa)),
        Some("blob-lapsed".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &["user"], from, None, None).expect("record draft");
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

/// One backend. The file's signer `a` ends its own key after every row it
/// stated (`ended`), or keeps it live (`!ended`). The words the gates answer follow the key's end.
async fn run(dsn: &str, ended: bool, seed: u8, base: u64) {
    let a = person(seed, dsn, base - 1).await;
    let b = person(seed + 1, dsn, 0).await;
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
            name: "lapsed",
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
    let big: Vec<u8> = format!("lapsed bytes {base} {seed} ")
        .into_bytes()
        .into_iter()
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
        .unwrap()
        .draft,
    )
    .await;
    let file = RowId(verdict("file row", &fr, &kd));
    e.put_edition2_statement(&fr, None).await.expect("file row");
    e.put_file_bytes(&file, &big).await.expect("bytes kept");
    let size = big.len() as u64;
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
    e.put_edition2_statement(&here, None)
        .await
        .expect("here kept");
    if ended {
        let rev = ciris_persist::ask::produce::revoke_key(
            &a.pen,
            &ciris_persist::ask::produce::KeyRevocation {
                revoked_key: &a.pen.iss,
                revoked_after_ms: Some(base + 5_000),
                placement: ciris_persist::ask::produce::GrantPlacement::Federation,
                trusted_through: &[],
                asserted_at_ms: base + 6_000,
            },
        )
        .expect("revocation draft");
        let rev = sign(&a, &rev).await;
        verdict("revocation", &rev, &kd);
        e.put_edition2_statement(&rev, None)
            .await
            .unwrap_or_else(|x| panic!("assert revocation refused: {x:?}"));
    }
    let offer = may_offer_blob(
        dir,
        &a.pen.iss,
        &b.pen.iss,
        &sha,
        &link(&b.pen.iss, size),
        true,
    )
    .await
    .unwrap_or_else(|x| panic!("assert offer errored: {x:?}"));
    let receive = may_receive_blob(dir, &b.pen.iss, &a.pen.iss, &sha, &link(&a.pen.iss, size))
        .await
        .unwrap_or_else(|x| panic!("assert receive errored: {x:?}"));
    let want = if ended { "lapsed" } else { "go" };
    assert!(
        offer.word() == want,
        "assert offer word {} wanted {want}, key ended: {ended}",
        offer.word()
    );
    assert!(
        receive.word() == want,
        "assert receive word {} wanted {want}, key ended: {ended}",
        receive.word()
    );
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

/// A database of the test's own on `CIRIS_PERSIST_TEST_PG_URL`'s server
/// (never the shared one: a seat question over every other test's rooms is
/// not this test's), dropped by [`drop_pg`].
async fn fresh_pg() -> Option<(String, String, String)> {
    let base = std::env::var("CIRIS_PERSIST_TEST_PG_URL").ok()?;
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
    Some((format!("{head}/{name}"), base, name))
}

async fn drop_pg(base: &str, name: &str) {
    let (client, conn) = tokio_postgres::connect(base, tokio_postgres::NoTls)
        .await
        .expect("connect base");
    tokio::spawn(conn);
    let _ = client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_row_of_an_ended_key_has_its_bytes_refused_sqlite() {
    run("sqlite::memory:", true, 0xA1, fresh_base()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_row_of_a_live_key_still_moves_sqlite() {
    run("sqlite::memory:", false, 0xA3, fresh_base()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_row_of_an_ended_key_has_its_bytes_refused_postgres() {
    let Some((dsn, base, name)) = fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn, true, 0xA5, fresh_base()).await;
    drop_pg(&base, &name).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_row_of_a_live_key_still_moves_postgres() {
    let Some((dsn, base, name)) = fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    run(&dsn, false, 0xA7, fresh_base()).await;
    drop_pg(&base, &name).await;
}
