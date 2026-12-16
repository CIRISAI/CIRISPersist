//! A room act signed by a key on a device list names the head of that list
//! under `refs.also.voice`: exactly one row, for a `Private` voice and for a
//! `Roster` voice alike, from every producer that takes a `RoomAct`; a public
//! voice names none. A resignation in a public room names the head of the
//! signer's own device list too. The door keeps each of these rows. Runs on
//! sqlite; postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    content_class_flag, moderation_ballot, objection_raised, quarantine_release,
    quarantine_withhold, slashing_verdict, view_consent, Flag, RoomAct,
};
use ciris_persist::ask::produce::{
    found_room, further_voice, resign, Founder, Founding, GroupKind, Pen, ResignRefs, RoomVoice,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

async fn person(dsn: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "room-voice").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("room-voice-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("room-voice".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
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

async fn put(e: &Engine, st: &[u8], what: &str) -> RowId {
    if let Err(err) = e.put_edition2_statement(st, None).await {
        panic!("{what}: the door refused the row: {err:?}");
    }
    RowId::of_statement(st).expect("row id")
}

/// A community founded by `a` and `b`, `a` holding `moderate` and `slash`.
async fn room(a: &Person, b: &Person) -> (String, RowId) {
    let founders = [
        Founder {
            key: a.pen.iss.clone(),
            role: None,
        },
        Founder {
            key: b.pen.iss.clone(),
            role: None,
        },
    ];
    let holder = [a.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 2] = [("moderate", &holder), ("slash", &holder)];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "voiced",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let fa = sign(a, &founded.draft).await;
    let fb = sign(b, &further_voice(&fa, &b.pen).unwrap()).await;
    let head = put(&a.engine, &fa, "founding").await;
    put(&a.engine, &fb, "founding, second voice").await;
    (founded.group, head)
}

/// How many rows `refs.also.voice` holds in `d`'s payload, `None` where the
/// row has no such member.
fn voice_rows(d: &Draft) -> Option<usize> {
    let p = cde::decode(&d.payload).expect("payload");
    let refs = p.get_text("refs")?.as_map()?.to_vec();
    let also = refs
        .iter()
        .find(|(k, _)| k.as_text() == Some("also"))?
        .1
        .as_map()?
        .to_vec();
    match &also.iter().find(|(k, _)| k.as_text() == Some("voice"))?.1 {
        Value::Array(a) => Some(a.len()),
        _ => None,
    }
}

async fn every_room_act_names_one_voice(dsn: &str) {
    let a = person(dsn).await;
    let b = person(dsn).await;
    for p in [&a, &b] {
        a.engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let (group, head) = room(&a, &b).await;
    // The voice head: a held row of the signer's own list stands in for it.
    let voice_head = head.0;
    for (label, voice) in [
        ("private", RoomVoice::Private(&voice_head)),
        ("roster", RoomVoice::Roster(&voice_head)),
    ] {
        let act = RoomAct {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            voice,
            asserted_at_ms: 2000,
        };
        let withhold = quarantine_withhold(&a.pen, &act, &b.pen.iss).expect("withhold");
        assert_eq!(voice_rows(&withhold), Some(1), "{label}: withhold");
        let w = sign(&a, &withhold).await;
        put(&a.engine, &w, &format!("{label}: withhold")).await;
        let release = quarantine_release(&a.pen, &act, &b.pen.iss, &w).expect("release");
        assert_eq!(voice_rows(&release), Some(1), "{label}: release");
        put(
            &a.engine,
            &sign(&a, &release).await,
            &format!("{label}: release"),
        )
        .await;
        let verdict = slashing_verdict(&a.pen, &act, &b.pen.iss, "proven_rogue").expect("verdict");
        assert_eq!(voice_rows(&verdict), Some(1), "{label}: verdict");
        put(
            &a.engine,
            &sign(&a, &verdict).await,
            &format!("{label}: verdict"),
        )
        .await;
        let flag = content_class_flag(
            &a.pen,
            &act,
            &Flag {
                item: &head.0,
                author: &b.pen.iss,
                class: "reported",
            },
        )
        .expect("flag");
        assert_eq!(voice_rows(&flag), Some(1), "{label}: flag");
        let f = sign(&a, &flag).await;
        let f_id = put(&a.engine, &f, &format!("{label}: flag")).await;
        let ballot = moderation_ballot(&b.pen, &act, &f_id.0, "for").expect("ballot");
        assert_eq!(voice_rows(&ballot), Some(1), "{label}: ballot");
        put(
            &a.engine,
            &sign(&b, &ballot).await,
            &format!("{label}: ballot"),
        )
        .await;
        let consent = view_consent(&b.pen, &act, "reported", &head.0).expect("view consent");
        assert_eq!(voice_rows(&consent), Some(1), "{label}: view consent");
        put(
            &a.engine,
            &sign(&b, &consent).await,
            &format!("{label}: view consent"),
        )
        .await;
        let objection = objection_raised(&b.pen, &act, &f_id.0, None).expect("objection");
        assert_eq!(voice_rows(&objection), Some(1), "{label}: objection");
        put(
            &a.engine,
            &sign(&b, &objection).await,
            &format!("{label}: objection"),
        )
        .await;
    }
    // A public voice names none.
    let act = RoomAct {
        kind: GroupKind::Community,
        group: &group,
        head: &head.0,
        voice: RoomVoice::Public,
        asserted_at_ms: 3000,
    };
    let withhold = quarantine_withhold(&a.pen, &act, &b.pen.iss).expect("withhold");
    assert_eq!(voice_rows(&withhold), None, "public: none");
}

/// A resignation in a public room names the head of the signer's own list.
async fn a_public_resignation_names_the_voice(dsn: &str) {
    let a = person(dsn).await;
    let b = person(dsn).await;
    a.engine
        .put_edition2_statement(&b.record, None)
        .await
        .expect("record");
    a.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("record");
    let (group, head) = room(&a, &b).await;
    let voice_head = head.0;
    let d = resign(
        &b.pen,
        GroupKind::Community,
        &group,
        &ResignRefs::PublicRoom {
            head: &head.0,
            voice: &voice_head,
            trusted_through: &[],
        },
        None,
        4000,
    )
    .expect("resign");
    assert_eq!(
        voice_rows(&d),
        Some(1),
        "a public resignation names the voice"
    );
    put(&a.engine, &sign(&b, &d).await, "public resignation").await;
}

macro_rules! both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn $sq() {
            $body("sqlite::memory:").await;
        }

        #[cfg(feature = "postgres")]
        #[tokio::test(flavor = "multi_thread")]
        async fn $pg() {
            let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            $body(&dsn).await;
            fresh_pg::drop_pg(&base, &name).await;
        }
    };
}

both!(
    sqlite_every_room_act_names_one_voice,
    postgres_every_room_act_names_one_voice,
    every_room_act_names_one_voice
);
both!(
    sqlite_a_public_resignation_names_the_voice,
    postgres_a_public_resignation_names_the_voice,
    a_public_resignation_names_the_voice
);
