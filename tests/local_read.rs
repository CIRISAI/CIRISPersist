//! v62.0.4 (CC 2.6.1.10) — a host reads its OWN room's rows with their blind
//! members put back (`Engine::row_payload_opened`), in a community (the
//! disclosures held in clear) and in a family (held sealed, opened with this
//! node's own at-rest key). The statement put is the one presenting the
//! disclosures (`Engine::sign_blind_draft`); the same row put bare reads with
//! its body absent, and the held statement carries no disclosure. Both
//! backends.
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "local-read").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("local-read-{seed}"),
        Some(Arc::new(mldsa)),
        Some("local-read".into()),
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

fn msg_body(n: u64) -> Value {
    Value::Map(vec![
        // deterministic key order, as the row holds it
        (Value::Text("n".into()), Value::Uint(n)),
        (
            Value::Text("text".into()),
            Value::Text(format!("hello {n}")),
        ),
    ])
}

async fn body(dsn: &str, kind: GroupKind) {
    let p = person(0xE1, dsn).await;
    let a = person(0xE2, dsn).await;
    let e = &p.engine;
    for x in [&p, &a] {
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
    let nonce: [u8; 32] = sha2::Sha256::digest(b"local-read-room").into();
    let founded = found_room(
        &p.pen,
        &Founding {
            kind,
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
    let facts = |at| ContentFacts {
        kind,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };

    // The statement presenting its disclosures: the body reads back.
    let blind = content_row(&p.pen, "chat:message:v1", &msg_body(1), &facts(2_000)).expect("row");
    assert!(
        !blind.disclosures.is_empty(),
        "the producer mints the body's blind members"
    );
    let shown = p.engine.sign_blind_draft(&blind).await.expect("signs");
    let row = RowId::of_statement(&shown).unwrap();
    e.put_edition2_statement(&shown, None).await.expect("put");
    let opened = e
        .row_payload_opened(&row)
        .await
        .expect("read")
        .expect("held");
    assert_eq!(
        opened.get_text("body"),
        Some(&msg_body(1)),
        "the host reads its own message body"
    );
    assert!(
        ciris_persist::federation::erasable::digests(&opened).is_empty(),
        "no member is left blind"
    );
    // A node outside the room is sent nothing of the row: the Kernel's copy
    // route puts it outside the audience, and the set did not stay in the
    // stored statement.
    let refused = e
        .statement_for_peer(&"local-read-stranger".to_owned(), &row)
        .await
        .expect_err("a stranger is not sent a room's row");
    assert!(
        matches!(
            refused,
            ciris_persist::ask::disclosures::DisclosureError::NotSent("not_audience")
        ),
        "{refused:?}"
    );

    // An edit, put the same way.
    let edit = ciris_persist::ask::produce::content_edit(
        &p.pen,
        "chat:message:v1",
        &shown,
        &msg_body(2),
        &facts(3_000),
    )
    .expect("edit");
    let edit_st = p.engine.sign_blind_draft(&edit).await.expect("signs");
    let edit_row = RowId::of_statement(&edit_st).unwrap();
    e.put_edition2_statement(&edit_st, None).await.expect("put");
    assert_eq!(
        e.row_payload_opened(&edit_row)
            .await
            .expect("read")
            .expect("held")
            .get_text("body"),
        Some(&msg_body(2)),
        "the host reads its own edit's body"
    );

    // The same kind of row put BARE: nobody holds its body.
    let bare = content_row(&p.pen, "chat:message:v1", &msg_body(3), &facts(4_000)).expect("row");
    let bare_st = p.engine.sign_draft(&bare.draft).await.expect("signs");
    let bare_row = RowId::of_statement(&bare_st).unwrap();
    e.put_edition2_statement(&bare_st, None).await.expect("put");
    let opened = e
        .row_payload_opened(&bare_row)
        .await
        .expect("read")
        .expect("held");
    let bare_body = opened.get_text("body").expect("the body map is in the row");
    assert!(
        bare_body.get_text("text").is_none(),
        "a blind member never presented is absent"
    );
    assert_eq!(bare_body.get_text("n"), Some(&Value::Uint(3)));
    assert!(!ciris_persist::federation::erasable::digests(&opened).is_empty());

    // A row this node does not hold.
    assert!(e
        .row_payload_opened(&RowId([0xAB; 32]))
        .await
        .expect("read")
        .is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_reads_its_own_community_rows_opened_sqlite() {
    body("sqlite::memory:", GroupKind::Community).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_reads_its_own_family_rows_opened_sqlite() {
    body("sqlite::memory:", GroupKind::Family).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_host_reads_its_own_community_rows_opened_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    body(&dsn, GroupKind::Community).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn a_host_reads_its_own_family_rows_opened_postgres() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("the postgres leg skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    body(&dsn, GroupKind::Family).await;
    fresh_pg::drop_pg(&base, &name).await;
}
