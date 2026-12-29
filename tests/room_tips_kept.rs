//! `Engine::room_tips_of` over the rows kept for the store (CIRISPersist#1389): the answer is the
//! one the messages themselves give, whether anything was kept before or not, and a row that did
//! not change is read once. One test in a file of its own, for it reads the process's counters.
#![cfg(feature = "sqlite")]

#[path = "common/seat_device.rs"]
mod seat_device;

use ciris_crypto::composite::CompositePublicKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::counters::counters;
use ciris_persist::ask::produce::{
    content_row, content_withdraw, found_room, further_voice, ContentFacts, Founder, Founding,
    GroupKind, Pen, Retraction, RoomVoice,
};
use ciris_persist::ask::rows::forget_kept_for_tests;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

struct Who {
    engine: Engine,
    pen: Pen,
    key: CompositePublicKey,
}

async fn who(n: u8) -> Who {
    let seed = [n; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "tips-kept").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("tips-kept-{n}"),
        Some(Arc::new(mldsa)),
        Some("tips-kept".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    Who {
        engine,
        pen: Pen { kid, iss },
        key,
    }
}

async fn sign(p: &Who, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

/// A room founded by `ps`, held by `at`.
async fn room(at: &Engine, ps: &[&Who], nonce: u8) -> (String, RowId) {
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
            nonce: &[nonce; 32],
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

/// A message signed by `by` as `pen`, over the rows of `prev`.
async fn post(by: &Who, pen: &Pen, at_room: (&str, &RowId), prev: &[RowId], at: u64) -> Vec<u8> {
    let further: Vec<[u8; 32]> = prev.iter().skip(1).map(|r| r.0).collect();
    let words = Value::Map(vec![(Value::Text("a".into()), Value::Uint(at))]);
    let d = content_row(
        pen,
        "chat:message:v1",
        &words,
        &ContentFacts {
            kind: GroupKind::Community,
            group: at_room.0,
            head: &at_room.1 .0,
            prev: prev.first().map(|p| &p.0),
            further_prev: &further,
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: at,
        },
    )
    .expect("a message");
    sign(by, &d.draft).await
}

/// What the member wrote in the room, as the test knows it.
#[derive(Default)]
struct Said(Vec<(u64, RowId, Vec<RowId>)>);

impl Said {
    /// The rows that none of the others names, the newest first.
    fn tips(&self) -> Vec<RowId> {
        let named: BTreeSet<RowId> = self.0.iter().flat_map(|m| m.2.clone()).collect();
        let mut free: Vec<(u64, RowId)> = self.0.iter().map(|m| (m.0, m.1)).collect();
        free.retain(|m| !named.contains(&m.1));
        free.sort_unstable_by(|a, b| b.cmp(a));
        free.into_iter().map(|m| m.1).collect()
    }
}

/// The answer over what is kept is the test's own, and so is the one of a process that has just
/// started and keeps nothing.
async fn is(e: &Engine, room: &str, member: &str, said: &Said, when: &str) {
    let member = member.to_owned();
    for kept in [true, false] {
        if !kept {
            forget_kept_for_tests();
        }
        let got = e.room_tips_of(room, &member).await.expect("tips").tips;
        assert_eq!(got, said.tips(), "{when}, over kept rows: {kept}");
    }
}

/// How many rows a question read from the store, and how many it had.
async fn reads(e: &Engine, room: &str, member: &str) -> (u64, u64) {
    let before = counters();
    let member = member.to_owned();
    e.room_tips_of(room, &member).await.expect("tips");
    let after = counters();
    (
        after.rows_read - before.rows_read,
        after.rows_shared - before.rows_shared,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn the_newest_rows_are_the_same_over_kept_rows_and_no_row_is_read_twice() {
    let (a, b, phone) = (who(1).await, who(2).await, who(3).await);
    let e = &a.engine;
    let mut records = vec![];
    for p in [&a, &b] {
        let d = key_record_draft(&p.key, &["user"], 0, None, None).expect("record");
        let st = sign(p, &d).await;
        put(e, &st).await;
        records.push(st);
    }
    seat_device::seat(
        e,
        &b.engine,
        &b.pen,
        &records[1],
        &phone.engine,
        &phone.pen,
        &phone.key,
        100,
    )
    .await;
    // B's phone writes as B.
    let as_b = Pen {
        kid: phone.pen.kid,
        iss: b.pen.iss.clone(),
    };
    let (here, h) = room(e, &[&a, &b], 7).await;
    let (there, t) = room(e, &[&a, &b], 8).await;
    let (here_at, there_at) = ((here.as_str(), &h), (there.as_str(), &t));
    let member = b.pen.iss.as_str();
    let mut said = Said::default();
    is(e, &here, member, &said, "nothing said").await;

    // Each device goes on from its own last message, and now and then one joins both lines. In
    // between come rows that are none of B's messages here.
    let mut last: [Option<RowId>; 2] = [None, None];
    for n in 0..24u64 {
        let on_phone = n % 3 == 1;
        let (by, pen, i) = if on_phone {
            (&phone, &as_b, 1)
        } else {
            (&b, &b.pen, 0)
        };
        let joins = n % 8 == 7;
        let prev: Vec<RowId> = if joins {
            last.iter().flatten().copied().collect()
        } else {
            last[i].into_iter().collect()
        };
        let at = 2_000 + 10 * n;
        let st = post(by, pen, here_at, &prev, at).await;
        let id = put(e, &st).await;
        said.0.push((at, id, prev));
        last[i] = Some(id);
        if joins {
            last = [Some(id); 2];
        }
        is(e, &here, member, &said, &format!("message {n}")).await;
        match n % 6 {
            // A writes here and names B's row as a predecessor, which hides nothing.
            0 => drop(put(e, &post(&a, &a.pen, here_at, &[id], at + 1).await).await),
            // B writes in another room.
            2 => drop(put(e, &post(&b, &b.pen, there_at, &[], at + 1).await).await),
            // B takes this message back, which is no message and leaves the line as it is.
            4 => {
                let gone = Retraction {
                    target_statement: &st,
                    head: &h.0,
                    voice: RoomVoice::Public,
                    asserted_at_ms: at + 1,
                };
                // The key that signed a message takes it back.
                let gone = content_withdraw(pen, &gone).expect("a withdrawal");
                put(e, &sign(by, &gone).await).await;
            }
            _ => continue,
        }
        is(e, &here, member, &said, &format!("after message {n}")).await;
    }
    assert!(said.tips().len() <= 2, "two lines at the most");

    // A message comes late: the one after it was held before, and names it.
    let early = post(&b, &b.pen, here_at, &[], 5_000).await;
    let early_id = RowId::of_statement(&early).expect("row id");
    let later = post(&b, &b.pen, here_at, &[early_id], 5_010).await;
    said.0.push((5_010, put(e, &later).await, vec![early_id]));
    is(
        e,
        &here,
        member,
        &said,
        "a message whose predecessor is missing",
    )
    .await;
    put(e, &early).await;
    said.0.push((5_000, early_id, vec![]));
    is(e, &here, member, &said, "the predecessor came").await;

    // No row is read twice: asked again nothing is read, and after one message that message is.
    let (_, had) = reads(e, &here, member).await;
    assert!(
        had >= said.0.len() as u64,
        "every message was looked at: {had}"
    );
    assert_eq!(reads(e, &here, member).await, (0, had), "asked again");
    let prev = said.tips();
    let one = put(e, &post(&b, &b.pen, here_at, &prev, 6_000).await).await;
    said.0.push((6_000, one, prev));
    assert_eq!(reads(e, &here, member).await, (1, had), "after one message");
    is(e, &here, member, &said, "the last").await;
}
