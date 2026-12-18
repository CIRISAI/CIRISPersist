//! A member's objection to a duty holder's lone act whose past is not all
//! held must not be skipped when the window of the act is over: a skipped
//! objection would let the act stand for good (CC 4.5.13, "The members' check:
//! one acts, the room may lift"). The read WAITS for the row the objection
//! names; once that row is held the objection counts and the act is lifted.
//!
//! Every row is made by a producer, signed by a person's own key and put
//! through the statement door. Postgres runs when `CIRIS_PERSIST_TEST_PG_URL`
//! is set. Run with `CIRIS_VERDICT_LOG=1` to see the reading's decisions.

#![cfg(feature = "sqlite")]

#[path = "common/verdict_log.rs"]
mod verdict_log;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    act_standing, objection_raised, quarantine_withhold, RoomAct, Standing,
};
use ciris_persist::ask::produce::{
    found_room, further_voice, Founder, Founding, GroupKind, Pen, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, AskError};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const DAY_MS: i64 = 86_400_000;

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
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "ask-objection").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("ask-objection-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("ask-objection".into()),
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

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// A community founded by all of `ps`, the first holding `moderate` and `slash`.
async fn room(ps: &[Person]) -> (String, RowId) {
    let founders: Vec<Founder> = ps
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let holder = [ps[0].pen.iss.as_str()];
    let duties: [(&str, &[&str]); 2] = [("moderate", &holder), ("slash", &holder)];
    let founded = found_room(
        &ps[0].pen,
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
    let first = sign(&ps[0], &founded.draft).await;
    let head = put(&ps[0].engine, &first).await;
    for p in &ps[1..] {
        let v = sign(p, &further_voice(&first, &p.pen).unwrap()).await;
        put(&ps[0].engine, &v).await;
    }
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

/// [`act`] naming `gap` as the signer's voice head (`refs.also.voice`): a row
/// that may not be held yet, so the row's past is not all held.
fn act_naming<'a>(group: &'a str, gap: &'a RowId, head: &'a RowId, at: u64) -> RoomAct<'a> {
    RoomAct {
        voice: RoomVoice::Private(&gap.0),
        ..act(group, head, at)
    }
}

/// Three members; the first withholds the third's key. The second objects
/// completely. The third objects naming a row nobody holds yet (the record of
/// a fourth person). The window (48 h) is over at the caller's instant.
async fn body(dsn: &str) {
    verdict_log::init();
    let mut ps = Vec::new();
    for _ in 0..3 {
        ps.push(person(dsn).await);
    }
    for p in &ps {
        ps[0]
            .engine
            .put_edition2_statement(&p.record, None)
            .await
            .expect("record");
    }
    let late = person(dsn).await; // its record is NOT put yet
    let gap = RowId::of_statement(&late.record).expect("row id");
    let a = &ps[0];
    let dir = a.engine.federation_directory();
    let (group, head) = room(&ps).await;
    let gid = group_id32(&group).expect("group id");
    let w = sign(
        a,
        &quarantine_withhold(&a.pen, &act(&group, &head, 2000), &ps[2].pen.iss).unwrap(),
    )
    .await;
    let w_id = put(&a.engine, &w).await;
    let now = now_ms();
    let at = u64::try_from(now).unwrap();
    let by_b = sign(
        &ps[1],
        &objection_raised(&ps[1].pen, &act(&group, &head, at), &w_id.0, None).unwrap(),
    )
    .await;
    put(&a.engine, &by_b).await;
    let by_c = sign(
        &ps[2],
        &objection_raised(
            &ps[2].pen,
            &act_naming(&group, &gap, &head, at),
            &w_id.0,
            None,
        )
        .unwrap(),
    )
    .await;
    put(&a.engine, &by_c).await;

    // The window is over, the member's objection names a row not held: the
    // act must NOT be read as standing for good; the read waits for the row.
    let over = now + 3 * DAY_MS;
    for when in [now, over] {
        let r = act_standing(dir.as_ref(), &gid, &w_id, when).await;
        match &r {
            Err(AskError::Waiting { lacks, .. }) => {
                assert!(lacks.contains(&gap), "it waits for the named row: {lacks:?}")
            }
            other => panic!(
                "a member's objection naming an unheld row must make the read wait (at +{} ms), got {other:?}",
                when - now
            ),
        }
    }

    // The row arrives: the objection counts, both members objected, the act is lifted.
    put(&a.engine, &late.record).await;
    let got = act_standing(dir.as_ref(), &gid, &w_id, over)
        .await
        .expect("the read goes on once the named row is held");
    assert_eq!(
        got.standing,
        Standing::Lifted,
        "both members objected in time: the act is lifted: {got:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_an_objection_naming_an_unheld_row_is_not_skipped_when_the_window_is_over() {
    body("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_an_objection_naming_an_unheld_row_is_not_skipped_when_the_window_is_over() {
    let Ok(dsn) = std::env::var("CIRIS_PERSIST_TEST_PG_URL") else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    body(&dsn).await;
}
