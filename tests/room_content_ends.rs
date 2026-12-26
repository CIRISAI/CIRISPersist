//! CC 3.1.3.2, "A room's content after a member's seat ends": the tips a
//! removal or a resignation names (`Engine::room_tips_of`). On sqlite, and on
//! postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    content_edit, content_row, content_withdraw, file_row, found_room, further_voice, ContentFacts,
    FileAddress, FileBody, Founder, Founding, GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

async fn person(dsn: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "room-tips").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("room-tips-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("room-tips".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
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

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// A room founded by `ps`, all signing, held by `at`.
async fn room(at: &Engine, ps: &[&Person]) -> (String, RowId) {
    let founders: Vec<Founder> = ps
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let holder = [ps[0].pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
    let founded = found_room(
        &ps[0].pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a room",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let first = sign(ps[0], &founded.draft).await;
    let head = put(at, &first).await;
    for p in &ps[1..] {
        put(at, &sign(p, &further_voice(&first, &p.pen).unwrap()).await).await;
    }
    (founded.group, head)
}

fn facts<'a>(
    group: &'a str,
    head: &'a RowId,
    prev: Option<&'a RowId>,
    further_prev: &'a [[u8; 32]],
    at: u64,
) -> ContentFacts<'a> {
    ContentFacts {
        kind: GroupKind::Community,
        group,
        head: &head.0,
        prev: prev.map(|p| &p.0),
        further_prev,
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    }
}

fn words(n: u64) -> Value {
    Value::Map(vec![(Value::Text("a".into()), Value::Uint(n))])
}

async fn post(by: &Person, f: &ContentFacts<'_>) -> Vec<u8> {
    let d = content_row(&by.pen, "chat:message:v1", &words(f.asserted_at_ms), f).expect("a post");
    sign(by, &d.draft).await
}

async fn run(dsn: &str) {
    let (a, b) = (person(dsn).await, person(dsn).await);
    let e = &a.engine;
    for p in [&a, &b] {
        put(e, &p.record).await;
    }
    let (here, h) = room(e, &[&a, &b]).await;
    let (there, t) = room(e, &[&a, &b]).await;
    let who = &b.pen.iss;
    let tips = |room: String| async move { e.room_tips_of(&room, who).await.expect("tips").tips };
    assert!(tips(here.clone()).await.is_empty(), "nothing said, no tip");

    // A chain of two, and two messages from two devices that did not know of
    // each other: three branches would be two after the second is named.
    let m1_st = post(&b, &facts(&here, &h, None, &[], 2_000)).await;
    let m1 = put(e, &m1_st).await;
    let m2 = put(e, &post(&b, &facts(&here, &h, Some(&m1), &[], 2_100)).await).await;
    let m3 = put(e, &post(&b, &facts(&here, &h, Some(&m1), &[], 2_200)).await).await;
    assert_eq!(
        tips(here.clone()).await,
        [m3, m2],
        "a fork is two tips, the newest first"
    );
    // The next message joins them, an old loose one among them.
    let loose = put(e, &post(&b, &facts(&here, &h, None, &[], 1_500)).await).await;
    let m4 = put(
        e,
        &post(&b, &facts(&here, &h, Some(&m3), &[m2.0, loose.0], 2_300)).await,
    )
    .await;
    assert_eq!(tips(here.clone()).await, [m4]);

    // Another room's row, another author's, and a retraction are no tips.
    let elsewhere = put(e, &post(&b, &facts(&there, &t, None, &[], 2_400)).await).await;
    put(e, &post(&a, &facts(&here, &h, None, &[], 2_500)).await).await;
    // An answer of A's that names B's row as its own predecessor hides nothing.
    put(e, &post(&a, &facts(&here, &h, Some(&m4), &[], 2_600)).await).await;
    let gone = content_withdraw(
        &b.pen,
        &Retraction {
            target_statement: &m1_st,
            head: &h.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 2_700,
        },
    )
    .expect("a retraction");
    put(e, &sign(&b, &gone).await).await;
    assert_eq!(tips(here.clone()).await, [m4]);
    assert_eq!(tips(there.clone()).await, [elsewhere]);

    // An edit and a file are content rows like any other.
    let edit = content_edit(
        &b.pen,
        "chat:message:v1",
        &m1_st,
        &words(7),
        &facts(&here, &h, None, &[], 2_800),
    )
    .expect("an edit");
    let edit = put(e, &sign(&b, &edit.draft).await).await;
    let bytes = b"a small file".to_vec();
    let digest = format!("sha256:{}", {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&bytes))
    });
    let file = file_row(
        &b.pen,
        FileAddress::Digest(&digest),
        bytes.len() as u64,
        Some(&bytes),
        &FileBody::Public {
            format: "text/plain",
            name: "f",
            codec: None,
        },
        &facts(&here, &h, None, &[], 2_900),
    )
    .expect("a file");
    let file = put(e, &sign(&b, &file.draft).await).await;
    assert_eq!(tips(here.clone()).await, [file, edit, m4]);

    // More than one row can name: the newest go first, the rest take rows of
    // their own.
    for i in 0..70u64 {
        put(e, &post(&b, &facts(&there, &t, None, &[], 3_000 + i)).await).await;
    }
    let many = e.room_tips_of(&there, &b.pen.iss).await.expect("tips");
    assert_eq!(many.tips.len(), 71);
    assert_eq!(many.tips.last(), Some(&elsewhere), "the oldest is last");
    let lists = many.in_rows();
    assert_eq!(lists.iter().map(Vec::len).collect::<Vec<_>>(), [64, 7]);
    assert_eq!(many.to_name(), lists[0]);
    assert!(lists[0].is_sorted() && !lists[0].contains(&elsewhere));
    assert!(e.room_tips_of("not-a-room", &b.pen.iss).await.is_err());
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_newest_rows_of_a_member_in_a_room() {
    Box::pin(run("sqlite::memory:")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_newest_rows_of_a_member_in_a_room() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    Box::pin(run(&dsn)).await;
    fresh_pg::drop_pg(&base, &name).await;
}
