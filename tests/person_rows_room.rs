//! v62.0.3 — `person_rows` over a REAL community roster: a community founded
//! by two founders (a concluded roster, as the seat fixtures found one). A row
//! the person wrote in that community is returned to a peer who is a member
//! and not to one who is not. Both backends.
#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    content_row, found_room, further_voice, ContentFacts, Founder, Founding, GroupKind, Pen,
    RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(seed: u8, dsn: &str) -> Person {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "person-room").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("person-room-{seed}"),
        Some(Arc::new(mldsa)),
        Some("person-room".into()),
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

async fn body(dsn: &str) {
    let p = person(0xD1, dsn).await; // the person, and a founder
    let a = person(0xD2, dsn).await; // a founder: in the room
    let b = person(0xD3, dsn).await; // not in the room
    let e = &p.engine;
    for x in [&p, &a, &b] {
        e.put_edition2_statement(&x.record, None)
            .await
            .expect("record");
    }
    let founders: Vec<Founder> = [&p, &a]
        .iter()
        .map(|x| Founder {
            key: x.pen.iss.clone(),
            role: None,
        })
        .collect();
    let nonce: [u8; 32] = sha2::Sha256::digest(b"person-rows-room").into();
    let founded = found_room(
        &p.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "room",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &nonce,
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found_room");
    let fp = p.engine.sign_draft(&founded.draft).await.expect("p signs");
    let fa = a
        .engine
        .sign_draft(&further_voice(&fp, &a.pen).expect("voice"))
        .await
        .expect("a signs");
    let head = RowId::of_statement(&fp).unwrap().0;
    e.put_edition2_statement(&fp, None).await.expect("fp");
    e.put_edition2_statement(&fa, None).await.expect("fa");
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2_000,
    };
    let msg = p
        .engine
        .sign_draft(
            &content_row(
                &p.pen,
                "chat:message:v1",
                &Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]),
                &facts,
            )
            .expect("content row")
            .draft,
        )
        .await
        .expect("p signs the message");
    let row = RowId::of_statement(&msg).unwrap();
    e.put_edition2_statement(&msg, None).await.expect("message");

    let who = p.pen.iss.clone();
    let to_a = e
        .person_rows(&who, &a.pen.iss, 256, None)
        .await
        .expect("page")
        .rows
        .into_iter()
        .map(|r| r.row)
        .collect::<Vec<_>>();
    let to_b = e
        .person_rows(&who, &b.pen.iss, 256, None)
        .await
        .expect("page")
        .rows
        .into_iter()
        .map(|r| r.row)
        .collect::<Vec<_>>();
    assert!(to_a.contains(&row), "a member receives the room's row");
    assert!(!to_b.contains(&row), "a non-member does not");
    let rec = RowId::of_statement(&p.record).unwrap();
    assert!(to_b.contains(&rec), "the key record is for everyone");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_room_row_reaches_a_member_and_not_an_outsider_sqlite() {
    body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_room_row_reaches_a_member_and_not_an_outsider_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    body(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
