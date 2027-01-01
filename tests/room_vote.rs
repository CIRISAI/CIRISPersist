//! v63.6.0 (CC 4.5.13; CIRISServer#1035) -- **the members' vote on a report,
//! whole**: a private room of three people, each with a room key and a store of
//! their own. One posts, one reports, two vote, a member's node holds the window
//! and lands it once it has run, and every store reads the same at every step,
//! whatever order the rows came in. On sqlite and postgres.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    content_class_flag, items_view, members_vote, members_window_step, moderation_ballot,
    open_reports, Flag, PageItem, RoomAct, WindowStep,
};
use ciris_persist::ask::produce::{
    accept_invitation, content_row, counted_widening, found_room, further_voice, key_record,
    propose_member, Change, ContentFacts, Founder, Founding, GroupKind, KeyRecord, Pen, Proposal,
    RoomKeyFacts, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::present::k5::moderation::Vote;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const DAY: u64 = 86_400_000;
const WINDOW: u64 = 2 * DAY;
const NONE: VoiceEntries<'static> = VoiceEntries::NoneCited;

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// A member: a room key, and the store of the device that holds it.
struct Member {
    store: Engine,
    pen: Pen,
    key: ciris_crypto::composite::CompositePublicKey,
}

async fn member(dsn: &str) -> Member {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "room-vote").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("room-vote-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("room-vote".into()),
    ));
    let store = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("store");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    Member {
        store,
        pen: Pen { kid, iss },
        key,
    }
}

async fn sign(m: &Member, d: &Draft) -> Vec<u8> {
    m.store.sign_draft(d).await.expect("sign")
}

/// The room key's record: the first row of its voice in the room.
async fn room_record(m: &Member, group: &str, at: u64) -> Vec<u8> {
    let person = ciris_verify_core::edition2::identity_ref(&fresh());
    let commitment =
        ciris_verify_core::edition2::room::seat_commitment(group, &m.pen.kid, &person, &fresh())
            .expect("commitment");
    let xw = vec![0x42u8; 1216];
    let d = key_record(&KeyRecord {
        key: &m.key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: Some(RoomKeyFacts {
            room: group,
            kind: GroupKind::Community,
            kem_xwing_pubkey: &xw,
            seat_commitment: &commitment,
            voice: None,
        }),
        issuer: None,
    })
    .expect("room key record");
    sign(m, &d).await
}

fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

/// `rows` into every store: the last one receives them last first.
async fn everywhere(ms: &[&Member], rows: &[Vec<u8>]) {
    for (i, m) in ms.iter().enumerate() {
        let mut rows: Vec<&Vec<u8>> = rows.iter().collect();
        if i + 1 == ms.len() {
            rows.reverse();
        }
        for st in rows {
            m.store
                .put_edition2_statement(st, None)
                .await
                .unwrap_or_else(|e| panic!("store {i} takes the row: {e}"));
        }
    }
}

/// `choice` twice, by B and by C. `want`: the count's answer, and whether a
/// reader still sees the item. `answers`: the item is a reply to this message,
/// which no store holds: nothing about the item waits for it (CC 2.7.3).
async fn vote(dsns: [&str; 3], choice: &str, want: Vote, answers: Option<[u8; 32]>) {
    let (a, b, c) = (
        member(dsns[0]).await,
        member(dsns[1]).await,
        member(dsns[2]).await,
    );
    let all = [&a, &b, &c];
    let t0 = now_ms() - 4 * DAY;
    let nonce = fresh();
    let group = ciris_persist::federation::edition2::group_id::derive_group_id(
        "community",
        &[a.pen.iss.as_str()],
        t0,
        &nonce,
    );
    let gid = group_id32(&group).expect("group id");
    // The room: A founds it and moderates, B and C join.
    let mut heads = Vec::new();
    let mut rows = Vec::new();
    for m in all {
        let st = room_record(m, &group, t0 - 100).await;
        heads.push(row(&st));
        rows.push(st);
    }
    let holders: [&str; 1] = [a.pen.iss.as_str()];
    let founded = found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "vote",
            founders: &[Founder {
                key: a.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[("moderate", &holders)],
            consensus_protocol: "majority",
            founded_at_ms: t0,
            nonce: &nonce,
            membership: Some("private"),
            cites: &[heads[0].0],
            voice: Some(&heads[0].0),
        },
    )
    .expect("found");
    assert_eq!(founded.group, group);
    let st = sign(&a, &founded.draft).await;
    let mut head = row(&st);
    rows.push(st);
    for (i, m) in [&b, &c].into_iter().enumerate() {
        let at = t0 + 1_000 * (i as u64 + 1);
        let prop = propose_member(
            &a.pen,
            &m.pen.iss,
            &Proposal {
                kind: GroupKind::Community,
                group: &group,
                head: &head.0,
                role: None,
                asserted_at_ms: at,
                expires_at_ms: at + 7 * DAY,
                voice: RoomVoice::Private(&heads[0].0),
                voice_entries: NONE,
            },
        )
        .expect("proposal");
        let prop = sign(&a, &prop).await;
        let voice = RoomVoice::Private(&heads[i + 1].0);
        let acc = accept_invitation(
            &m.pen,
            GroupKind::Community,
            &group,
            &row(&prop).0,
            None,
            &voice,
            &[],
            at + 10,
        )
        .expect("acceptance");
        let acc = sign(m, &acc).await;
        let wid = counted_widening(
            &a.pen,
            &Change {
                kind: GroupKind::Community,
                group: &group,
                member: &m.pen.iss,
                head: &head.0,
                further_heads: &[],
                effective_at_ms: at + 20,
                asserted_at_ms: at + 20,
                voice: RoomVoice::Private(&heads[0].0),
                voice_entries: NONE,
            },
            &row(&acc).0,
            None,
            at + 20,
        )
        .expect("widening");
        let wid = sign(&a, &wid).await;
        head = row(&wid);
        rows.extend([prop, acc, wid.clone()]);
        if i == 1 {
            // B is a member by then: a majority of two is both.
            rows.push(sign(&b, &further_voice(&wid, &b.pen).expect("voice")).await);
        }
    }
    everywhere(&all[..2], &rows).await;
    for st in &rows {
        c.store
            .put_edition2_statement(st, None)
            .await
            .expect("C takes the room");
    }

    // A posts, C reports it, B and C vote.
    let act = |i: usize, at: u64| RoomAct {
        kind: GroupKind::Community,
        group: &group,
        head: &head.0,
        voice: RoomVoice::Private(&heads[i].0),
        asserted_at_ms: at,
    };
    let t1 = t0 + DAY;
    let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]);
    let post = content_row(
        &a.pen,
        "chat:message:v1",
        &body,
        &ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: answers.as_ref(),
            voice: RoomVoice::Private(&heads[0].0),
            asserted_at_ms: t1,
        },
    )
    .expect("post")
    .draft;
    let post = sign(&a, &post).await;
    let item = row(&post);
    let report = content_class_flag(
        &c.pen,
        &act(2, t1 + 10),
        &Flag {
            after: &[],
            item: &item.0,
            author: &a.pen.iss,
            class: "reported",
        },
    )
    .expect("report");
    let report_st = sign(&c, &report).await;
    let report = row(&report_st);
    let mut said = vec![post, report_st];
    for (i, m) in [(1, &b), (2, &c)] {
        let d = moderation_ballot(&m.pen, &act(i, t1 + 20), &report.0, choice).expect("ballot");
        said.push(sign(m, &d).await);
    }
    everywhere(&all, &said).await;

    let sees = |m: &Member| {
        let (dir, me) = (m.store.federation_directory(), m.pen.iss.clone());
        async move {
            let at = i64::try_from(now_ms()).unwrap();
            let v = items_view(dir.as_ref(), &gid, &[item], &me, at)
                .await
                .expect("view");
            v[0].1.clone()
        }
    };
    // Voted, not counted: open on every store, and the item in plain view.
    for (i, m) in all.iter().enumerate() {
        let dir = m.store.federation_directory();
        let list = open_reports(dir.as_ref(), &gid, i64::try_from(now_ms()).unwrap())
            .await
            .expect("list");
        assert!(list.waiting.is_empty(), "store {i}: {list:?}");
        let [one] = list.open.as_slice() else {
            panic!("store {i}: one open report: {list:?}");
        };
        assert_eq!((one.report, one.ballots), (report, 2), "store {i}");
        assert_eq!(
            members_vote(dir.as_ref(), &gid, &report).await.unwrap(),
            Vote::Uncarried,
            "store {i}: nobody has counted yet"
        );
        assert_eq!(sees(m).await, PageItem::Shown, "store {i}");
    }

    // B's node holds the window, and lands it when it has run.
    let step = |m: &Member, at: u64| {
        let (dir, pen) = (m.store.federation_directory(), m.pen.clone());
        async move {
            members_window_step(
                dir.as_ref(),
                &gid,
                &report,
                &pen,
                i64::try_from(at).unwrap(),
            )
            .await
            .unwrap_or_else(|e| panic!("step: {e}"))
        }
    };
    let held_at = now_ms() - WINDOW - 1_000;
    let WindowStep::Hold(d) = step(&b, held_at).await else {
        panic!("a held row first");
    };
    everywhere(&all, &[sign(&b, &d).await]).await;
    assert!(matches!(
        step(&b, held_at + WINDOW - 1).await,
        WindowStep::Waiting { .. }
    ));
    let WindowStep::Land(d) = step(&b, held_at + WINDOW).await else {
        panic!("a landing once the window has run");
    };
    everywhere(&all, &[sign(&b, &d).await]).await;

    for (i, m) in all.iter().enumerate() {
        let dir = m.store.federation_directory();
        assert_eq!(
            members_vote(dir.as_ref(), &gid, &report).await.unwrap(),
            want,
            "store {i}: the count"
        );
        let list = open_reports(dir.as_ref(), &gid, i64::try_from(now_ms()).unwrap())
            .await
            .expect("list");
        assert!(list.open.is_empty() && list.waiting.is_empty(), "store {i}");
        let seen = sees(m).await;
        assert_eq!(
            matches!(seen, PageItem::Shown),
            want == Vote::For,
            "store {i}: {seen:?}"
        );
    }
}

fn big<F, Fut>(f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 << 20)
                .build()
                .expect("runtime")
                .block_on(f());
        })
        .expect("thread")
        .join()
        .expect("the test body");
}

const MEMORY: [&str; 3] = ["sqlite::memory:"; 3];

#[test]
fn sqlite_three_stores_keep_an_item() {
    big(|| vote(MEMORY, "for", Vote::For, None));
}

#[test]
fn sqlite_three_stores_gate_an_item() {
    big(|| vote(MEMORY, "against", Vote::Against, None));
}

#[cfg(feature = "postgres")]
async fn on_postgres(choice: &'static str, want: Vote, answers: Option<[u8; 32]>) {
    let mut dbs = Vec::new();
    for _ in 0..3 {
        let Some(db) = fresh_pg::fresh_pg().await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        dbs.push(db);
    }
    vote([&dbs[0].0, &dbs[1].0, &dbs[2].0], choice, want, answers).await;
    for (_, base, name) in &dbs {
        fresh_pg::drop_pg(base, name).await;
    }
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_three_stores_keep_an_item() {
    big(|| on_postgres("for", Vote::For, None));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_three_stores_gate_an_item() {
    big(|| on_postgres("against", Vote::Against, None));
}

#[test]
fn sqlite_three_stores_gate_a_reply_to_a_message_nobody_holds() {
    big(|| vote(MEMORY, "against", Vote::Against, Some([0x7e; 32])));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_three_stores_gate_a_reply_to_a_message_nobody_holds() {
    big(|| on_postgres("against", Vote::Against, Some([0x7e; 32])));
}
