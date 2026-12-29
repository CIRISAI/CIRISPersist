//! CIRISPersist#1389 — **which statement did a peer send?** The replicated
//! door compares the row id a peer offers with the bytes. It does not know
//! which statement the caller had asked for, and the row id cannot say it:
//! several statements can be voices of one row. The caller compares the
//! statement id itself, with `receipts::statement_id_of`.

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::admit::ids_of;
use ciris_persist::ask::produce::{found_room, further_voice, Founder, Founding, GroupKind};
use ciris_persist::federation::edition2::ingest::ReplicatedStatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use erase_scene::*;

fn row(statement: &[u8]) -> [u8; 32] {
    RowId::of_statement(statement).expect("a row").0
}

fn id(statement: &[u8]) -> [u8; 32] {
    statement_id_of(statement).expect("a statement")
}

/// The caller wants X. The peer answers with the bytes of Y and Y's row id:
/// the door keeps Y and says so, and only the statement id tells that it is
/// not X.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_answers_with_another_statement() {
    let author = person(0x71, "sqlite::memory:").await;
    let node = person(0x72, "sqlite::memory:").await;
    let (room, x, _, _) = chat_in_room(&author, &author, "the one wanted", 3).await;
    let (_, y, _, _) = chat_in_room(&author, &author, "another one", 3).await;
    assert_ne!(id(&x), id(&y));
    let e = &node.engine;
    for st in [&author.record, &room] {
        e.put_edition2_statement(st, None).await.expect("held");
    }
    let from = &author.pen.iss;
    // Y's bytes under X's row id: this the door sees.
    let no = e.apply_replicated_statement_from(&y, &row(&x), from).await;
    assert!(no.unwrap_err().to_string().contains("offered as"));
    // Y's bytes under Y's own row id: a good statement, kept.
    let out = e.apply_replicated_statement_from(&y, &row(&y), from).await;
    assert!(matches!(out, Ok(ReplicatedStatementOutcome::Admitted(_))));
    let dir = e.federation_directory();
    assert!(dir.edition2_statement(&id(&y)).await.unwrap().is_some());
    assert!(dir.edition2_statement(&id(&x)).await.unwrap().is_none());
    // What the caller compares, before the door or after it.
    assert_eq!(ids_of(&y).unwrap(), (id(&y), RowId(row(&y))));
}

/// Two voices of one row: the row id is the same, the statement ids are not.
#[tokio::test(flavor = "multi_thread")]
async fn two_voices_of_one_row() {
    let a = person(0x73, "sqlite::memory:").await;
    let b = person(0x74, "sqlite::memory:").await;
    let founders: Vec<Founder> = [&a, &b]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "two voices",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[5; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("a room");
    let one = a.engine.sign_draft(&founded.draft).await.expect("a signs");
    let other = further_voice(&one, &b.pen).expect("a further voice");
    let other = b.engine.sign_draft(&other).await.expect("b signs");
    assert_eq!(row(&one), row(&other));
    assert_ne!(id(&one), id(&other));
}

/// A voice of a genesis bundle is no row: `ids_of` has no answer for it, and
/// `statement_id_of` has.
#[test]
fn a_voice_of_a_genesis_bundle() {
    let voices: [&[u8]; 3] = [
        include_bytes!("vectors/genesis/humanity-accord-v1/package/voice-0.cose"),
        include_bytes!("vectors/genesis/humanity-accord-v1/package/voice-1.cose"),
        include_bytes!("vectors/genesis/humanity-accord-v1/package/voice-2.cose"),
    ];
    let mut ids = std::collections::BTreeSet::new();
    for v in voices {
        assert!(RowId::of_statement(v).is_none());
        let no = ids_of(v).unwrap_err();
        assert!(no.to_string().contains("not_a_row_statement"), "{no}");
        ids.insert(id(v));
    }
    assert_eq!(ids.len(), 3, "each voice has an id of its own");
}
