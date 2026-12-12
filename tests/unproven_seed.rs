//! v62.8.0 -- a row found by a SELECTOR (a scan by family, the `sub` index, the
//! rows naming X) that no held statement proves is no voice: it is not part of
//! the reading and does not make it wait. A row the CALLER names by id still
//! waits on it.
//!
//! Each witness builds a small legitimate world, records the answer, then
//! stores a statement by a STRANGER key with no held key record (variant `A`)
//! and, in a second pass, a statement signed by a held stranger key under a
//! victim's `iss` (variant `B`: its kid is no key of that `iss`), and asserts
//! the answer is unchanged and not Waiting.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::claims::consent_may_send;
use ciris_persist::ask::moderation::{
    content_class_flag, content_class_flags, members_vote, moderation_ballot, Flag, RoomAct,
};
use ciris_persist::ask::produce::{
    consent_grant, content_row, found_room, further_voice, owner_binding, BindingScope, ClaimScope,
    ContentFacts, Founder, Founding, GroupKind, Pen, ReplicationGrant, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, AskError};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "unproven-seed").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("unproven-seed-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("unproven-seed".into()),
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

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// `n` people; the first one's store holds the key records of all but the
/// LAST, the stranger, whose key record is held nowhere.
async fn people(dsn: &str, n: usize) -> Vec<Person> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(person(dsn).await);
    }
    for p in &v[..n - 1] {
        v[0].engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    v
}

/// The two ways a statement is unproven.
#[derive(Clone, Copy, Debug)]
enum Variant {
    /// A stranger's own pen: its key record is not held.
    NoRecord,
    /// A held stranger key under the victim's `iss`: no key of that `iss`.
    UnderVictim,
    /// A stranger WITH a held key record signs only a further voice over a
    /// row the victim authored: the statement is proven, and the row is held
    /// as a voice whose author has stated nothing here.
    OtherAuthor,
}

/// The pen a stranger signs with, and the store made ready for it.
async fn forged_pen(v: Variant, stranger: &Person, victim: &Person, e: &Engine) -> Pen {
    match v {
        Variant::NoRecord | Variant::OtherAuthor => stranger.pen.clone(),
        Variant::UnderVictim => {
            put(e, &stranger.record).await;
            Pen {
                kid: stranger.pen.kid,
                iss: victim.pen.iss.clone(),
            }
        }
    }
}

const VARIANTS: [Variant; 3] = [
    Variant::NoRecord,
    Variant::UnderVictim,
    Variant::OtherAuthor,
];

/// The stranger's statement of the row `build` drafts, put in `e`: its row id.
/// For `OtherAuthor` the row is the victim's (the payload `author`), held only
/// in the stranger's further voice.
async fn put_alien(
    v: Variant,
    stranger: &Person,
    victim: &Person,
    e: &Engine,
    build: impl Fn(&Pen) -> Draft,
) -> RowId {
    if let Variant::OtherAuthor = v {
        let st = sign(victim, &build(&victim.pen)).await;
        let voice = sign(stranger, &further_voice(&st, &stranger.pen).expect("voice")).await;
        put(e, &stranger.record).await;
        put(e, &voice).await;
        return RowId::of_statement(&st).expect("row id");
    }
    let pen = forged_pen(v, stranger, victim, e).await;
    let alien = sign(stranger, &build(&pen)).await;
    put(e, &alien).await
}

fn grant<'a>(peer: &'a str, classes: &'a [&'a str]) -> ReplicationGrant<'a> {
    ReplicationGrant {
        peer,
        classes,
        for_key: None,
        valid_until_ms: None,
        scope: ClaimScope::SelfCollective,
        cites: &[],
        cohorts: None,
        asserted_at_ms: 1000,
        replaces: None,
    }
}

/// w1, w2 and the positive: the consent reading.
async fn consent_body(dsn: &str) {
    for v in VARIANTS {
        let ps = people(dsn, 3).await;
        let (node, peer, stranger) = (&ps[0], &ps[1], &ps[2]);
        let e = &node.engine;
        let dir = e.federation_directory();
        let g = sign(
            node,
            &consent_grant(&node.pen, &grant(&peer.pen.iss, &["trace:"])).unwrap(),
        )
        .await;
        let grant_id = put(e, &g).await;
        let now = Some(10_000);
        let ask = |at: Option<RowId>| {
            let dir = dir.clone();
            let (n, p) = (node.pen.iss.clone(), peer.pen.iss.clone());
            async move { consent_may_send(dir.as_ref(), &n, &p, "trace:x:v1", at.as_ref(), now).await }
        };
        let before = ask(None).await.expect("the legitimate answer");
        assert_eq!(before.grants, vec![grant_id], "{v:?}");

        // w1: a stranger's consent grant naming the same peer (a class of
        // its own, so it is a row of its own even under the victim's `iss`).
        // Under `OtherAuthor` the stranger is the grant's PEER (a role of the
        // row, so the door keeps its further voice over the node's grant).
        let named = if matches!(v, Variant::OtherAuthor) {
            stranger.pen.iss.as_str()
        } else {
            peer.pen.iss.as_str()
        };
        let alien_id = put_alien(v, stranger, node, e, |pen| {
            consent_grant(pen, &grant(named, &["capacity:"])).unwrap()
        })
        .await;
        let after = ask(None)
            .await
            .unwrap_or_else(|e| panic!("w1 {v:?}: not Waiting: {e:?}"));
        assert_eq!(
            (&after.grant, &after.grants, &after.waiting),
            (&before.grant, &before.grants, &before.waiting),
            "w1 {v:?}: an unproven grant changes nothing"
        );

        // w2: a stranger's ownership row whose `sub` is a party of the grant
        // (not for `OtherAuthor`: a proven half-voiced binding waits, by the
        // owner-binding rule).
        if !matches!(v, Variant::OtherAuthor) {
            let pen = forged_pen(v, stranger, node, e).await;
            let bd = owner_binding(
                &pen,
                &peer.pen.iss,
                &["infra:serve".to_owned()],
                &BindingScope::Federation,
                500,
            )
            .expect("binding");
            put(e, &sign(stranger, &bd).await).await;
            let after = ask(None)
                .await
                .unwrap_or_else(|e| panic!("w2 {v:?}: not Waiting: {e:?}"));
            assert_eq!(
                (&after.grant, &after.grants, &after.waiting),
                (&before.grant, &before.grants, &before.waiting),
                "w2 {v:?}: an unproven ownership row changes nothing"
            );
        }

        // Positive: the same unproven grant, passed BY ID, still waits.
        let asked = ask(Some(alien_id)).await;
        assert!(
            matches!(asked, Err(AskError::Waiting { .. })),
            "positive {v:?}: a row asked for by id waits: {asked:?}"
        );
    }
}

/// A community of `a` and `b`, `a` holding the moderation duties.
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
            name: "moderated",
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
    let head = put(&a.engine, &fa).await;
    put(&a.engine, &fb).await;
    (founded.group, head)
}

fn act<'a>(group: &'a str, head: &'a RowId, at: u64) -> RoomAct<'a> {
    RoomAct {
        kind: GroupKind::Community,
        group,
        head: &head.0,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    }
}

/// w3 and w4: a ballot naming a real proposal, read as the vote (w3) and as
/// the flags' ballots and answers (w4).
async fn moderation_body(dsn: &str) {
    // `OtherAuthor` is not run here: the door refuses a further voice over a
    // ballot by an `iss` that is no role of the row (`iss_not_in_role`).
    for v in VARIANTS
        .into_iter()
        .filter(|v| !matches!(v, Variant::OtherAuthor))
    {
        let ps = people(dsn, 3).await;
        let (a, b, stranger) = (&ps[0], &ps[1], &ps[2]);
        let e = &a.engine;
        let dir = e.federation_directory();
        let (group, head) = room(a, b).await;
        let gid = group_id32(&group).expect("group id");
        let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 2000,
        };
        let msg = sign(
            b,
            &content_row(&b.pen, "chat:message:v1", &body, &facts)
                .unwrap()
                .draft,
        )
        .await;
        let item = put(e, &msg).await;
        let flag = sign(
            b,
            &content_class_flag(
                &b.pen,
                &act(&group, &head, 2200),
                &Flag {
                    item: &item.0,
                    author: &b.pen.iss,
                    class: "reported",
                },
            )
            .unwrap(),
        )
        .await;
        let flag_id = put(e, &flag).await;
        let real = sign(
            a,
            &moderation_ballot(&a.pen, &act(&group, &head, 2400), &flag_id.0, "against").unwrap(),
        )
        .await;
        put(e, &real).await;

        let vote0 = members_vote(dir.as_ref(), &gid, &flag_id)
            .await
            .expect("the legitimate vote");
        let flags0 = content_class_flags(dir.as_ref(), &gid, &item)
            .await
            .expect("the legitimate flags");
        assert!(flags0.waiting.is_empty(), "{flags0:?}");

        // A stranger's ballot naming the real proposal.
        put_alien(v, stranger, a, e, |pen| {
            moderation_ballot(pen, &act(&group, &head, 2500), &flag_id.0, "for").unwrap()
        })
        .await;

        let vote1 = members_vote(dir.as_ref(), &gid, &flag_id)
            .await
            .unwrap_or_else(|e| panic!("w3 {v:?}: not Waiting: {e:?}"));
        assert_eq!(
            format!("{vote0:?}"),
            format!("{vote1:?}"),
            "w3 {v:?}: an unproven ballot changes no vote"
        );
        let flags1 = content_class_flags(dir.as_ref(), &gid, &item)
            .await
            .unwrap_or_else(|e| panic!("w4 {v:?}: not Waiting: {e:?}"));
        assert_eq!(
            format!("{flags0:?}"),
            format!("{flags1:?}"),
            "w4 {v:?}: an unproven ballot or answer changes no flag reading"
        );
    }
}

macro_rules! both {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread")]
            async fn sqlite() {
                $body("sqlite::memory:").await;
            }
            #[cfg(feature = "postgres")]
            #[tokio::test(flavor = "multi_thread")]
            async fn postgres() {
                let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
                    eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                    return;
                };
                $body(&dsn).await;
            }
        }
    };
}

both!(consent, consent_body);
both!(moderation, moderation_body);
