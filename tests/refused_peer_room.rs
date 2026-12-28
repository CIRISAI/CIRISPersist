//! CC 3.4, "A node's refusal of a peer", in rooms: the node still takes every
//! row of a room both are in, the signer seated at the head the row names, and
//! no other row of the refused peer.
#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{content_class_flag, refuse_peer, Flag, RefusedPeer, RoomAct};
use ciris_persist::ask::produce::{
    content_row, counted_removal, found_room, further_voice, Change, ContentFacts, Founder,
    Founding, GroupKind, Pen, RoomVoice, VoiceEntries,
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

async fn person() -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "refused-room").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("refused-room-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("refused-room".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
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

/// What the door of `e` says to `st`: taken, not taken, or it waits.
async fn door(e: &Engine, st: &[u8]) -> &'static str {
    match e.put_edition2_statement(st, None).await {
        Ok(_) => "taken",
        Err(err) => {
            let m = format!("{err:?}");
            if m.contains("refused_peer") {
                "not taken"
            } else if m.contains("AttesterKeyUnknown") {
                "waits"
            } else {
                panic!("another answer: {m}")
            }
        }
    }
}

fn check(wrong: &mut Vec<String>, got: &str, want: &str, what: &str) {
    if got != want {
        wrong.push(format!("{what}: {got}, not {want}"));
    }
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

async fn post(by: &Person, group: &str, head: &RowId, at: u64) -> Vec<u8> {
    let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(at))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let c = content_row(&by.pen, "chat:message:v1", &body, &facts).expect("a post");
    sign(by, &c.draft).await
}

/// The door's present rules read the signer's seat now, not at the head the row
/// names: they miss two of these. It passes over `ask::seats::refused`.
#[ignore = "the door does not ask the Kernel's gather yet"]
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_peers_rows_are_taken_in_a_room_both_are_in_alone() {
    let (n, b, c, s) = (
        person().await,
        person().await,
        person().await,
        person().await,
    );
    let e = &n.engine;
    for p in [&n, &b, &c, &s] {
        put(e, &p.record).await;
    }
    let (both, both_head) = room(e, &[&c, &n, &b]).await;
    let (without_n, without_n_head) = room(e, &[&c, &b, &s]).await;
    let (without_b, without_b_head) = room(e, &[&c, &n, &s]).await;
    let item = put(e, &post(&c, &both, &both_head, 1_500).await).await;
    let refusal = refuse_peer(
        &n.pen,
        &RefusedPeer {
            node: &n.pen.iss,
            peer: &b.pen.iss,
            head: None,
            asserted_at_ms: 2_000,
        },
    )
    .unwrap();
    put(e, &sign(&n, &refusal).await).await;

    let mut wrong: Vec<String> = Vec::new();
    // Others are as they were, in every room.
    for (p, g, h) in [
        (&c, &both, &both_head),
        (&c, &without_n, &without_n_head),
        (&s, &without_b, &without_b_head),
    ] {
        check(
            &mut wrong,
            door(e, &post(p, g, h, 2_100).await).await,
            "taken",
            "a row of another person",
        );
    }
    // B, refused.
    let b_in_both = post(&b, &both, &both_head, 2_200).await;
    check(
        &mut wrong,
        door(e, &b_in_both).await,
        "taken",
        "a room both are in",
    );
    let report = content_class_flag(
        &b.pen,
        &RoomAct {
            kind: GroupKind::Community,
            group: &both,
            head: &both_head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 2_300,
        },
        &Flag {
            after: &[],
            item: &item.0,
            author: &c.pen.iss,
            class: "reported",
        },
    )
    .unwrap();
    check(
        &mut wrong,
        door(e, &sign(&b, &report).await).await,
        "taken",
        "a report in a room both are in",
    );
    check(
        &mut wrong,
        door(e, &post(&b, &without_n, &without_n_head, 2_400).await).await,
        "not taken",
        "a room the node's person is not in",
    );
    check(
        &mut wrong,
        door(e, &post(&b, &without_b, &without_b_head, 2_500).await).await,
        "not taken",
        "a room the peer is not in",
    );
    check(
        &mut wrong,
        door(e, &post(&b, &both, &RowId(fresh()), 2_600).await).await,
        "waits",
        "the head it names is not held",
    );

    // C and N remove B. A row B wrote at the head B was seated at is a row of a
    // room both were in; one at the head without B is not.
    let removal = counted_removal(
        &c.pen,
        &Change {
            kind: GroupKind::Community,
            group: &both,
            member: &b.pen.iss,
            head: &both_head.0,
            further_heads: &[],
            effective_at_ms: 3_000,
            asserted_at_ms: 3_000,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        },
        3_000,
        &[],
        None,
    )
    .unwrap();
    let removal = sign(&c, &removal).await;
    let after = put(e, &removal).await;
    put(
        e,
        &sign(&n, &further_voice(&removal, &n.pen).unwrap()).await,
    )
    .await;
    check(
        &mut wrong,
        door(e, &post(&b, &both, &after, 3_100).await).await,
        "not taken",
        "at the head that leaves the peer out",
    );
    check(
        &mut wrong,
        door(e, &post(&b, &both, &both_head, 2_700).await).await,
        "taken",
        "at the head the peer was seated at",
    );
    check(
        &mut wrong,
        door(e, &post(&c, &both, &after, 3_200).await).await,
        "taken",
        "another member's",
    );
    assert!(wrong.is_empty(), "{wrong:#?}");
}
