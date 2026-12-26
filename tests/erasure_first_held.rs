//! The window of a members' report runs from the instant its row was first
//! held, also where the row has a second voice by the author's other device.
//! SQLite and PostgreSQL.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::moderation::{content_class_flag, members_action_tombstone, Flag, RoomAct};
use ciris_persist::ask::produce::{further_voice, Founder, Founding, GroupKind, RoomVoice};
use ciris_persist::ask::seats::{group_id32, AskError};
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

async fn body(dsn_a: &str, dsn_b: &str, dsn_d: &str, dsn_n: &str) {
    let a = person(0xC1, dsn_a).await; // holds `moderate`
    let b = person(0xC2, dsn_b).await; // the flag's author
    let b2 = person(0xC3, dsn_d).await; // b's other device
    let n = person(0xC4, dsn_n).await; // the node
    for r in [&a.record, &b.record] {
        n.engine
            .put_edition2_statement(r, None)
            .await
            .expect("step 1: the records are held");
    }
    add_device_at(&n.engine, &b, &b2, 600, true, None).await;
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
    let founded = ciris_persist::ask::produce::found_room(
        &a.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "first held",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &[21; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let fa = a.engine.sign_draft(&founded.draft).await.expect("a signs");
    let fb = b
        .engine
        .sign_draft(&further_voice(&fa, &b.pen).unwrap())
        .await
        .expect("b signs");
    for (st, step) in [(&fa, "step 2: the founding"), (&fb, "step 3: b's voice")] {
        n.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("{step} is held: {e:?}"));
    }
    let head = RowId::of_statement(&fa).unwrap();
    use ciris_persist::ask::produce::{content_row, ContentFacts};
    use ciris_verify_core::cde::Value;
    let body = Value::Map(vec![(Value::Text("a".into()), Value::Uint(1))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 1500,
    };
    let item_d = content_row(&b.pen, "chat:message:v1", &body, &facts).expect("chat");
    let item_st = b.engine.sign_blind_draft(&item_d).await.expect("b signs");
    n.engine
        .put_edition2_statement(&item_st, None)
        .await
        .expect("step 4: the item is held");
    let item = RowId::of_statement(&item_st).unwrap();
    // The flag is signed by b's second device ALONE: its `iss` is b, its
    // key is the device's.
    let device_pen = ciris_persist::ask::produce::Pen {
        kid: b2.pen.kid,
        iss: b.pen.iss.clone(),
    };
    let flag_d = content_class_flag(
        &device_pen,
        &RoomAct {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 1600,
        },
        &Flag {
            after: &[],
            item: &item.0,
            author: &b.pen.iss,
            class: "reported",
        },
    )
    .expect("flag");
    let flag = b2.engine.sign_draft(&flag_d).await.expect("b2 signs");
    n.engine
        .put_edition2_statement(&flag, None)
        .await
        .unwrap_or_else(|e| {
            panic!("step 5: the flag signed by b's second device alone is refused: {e:?}")
        });
    let proposal = RowId::of_statement(&flag).unwrap();
    let gid = group_id32(&founded.group).expect("group id");
    let dir = n.engine.federation_directory();
    let sha = hex::encode([0x5Au8; 32]);
    let now = chrono::Utc::now();
    let r = members_action_tombstone(
        dir.as_ref(),
        &gid,
        &proposal,
        &sha,
        &a.pen.iss,
        now + chrono::Duration::days(1),
    )
    .await;
    assert!(
        matches!(r, Err(AskError::Undecided { .. })),
        "step 7: a day after it was first held the window is open: {r:?}"
    );
    let t = members_action_tombstone(
        dir.as_ref(),
        &gid,
        &proposal,
        &sha,
        &a.pen.iss,
        now + chrono::Duration::days(4),
    )
    .await
    .unwrap_or_else(|e| panic!("step 8: the window ran from the first holding: {e:?}"));
    assert!(t.tombstoned, "step 9: the tombstone is written");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_with_a_second_device_voice_has_its_window_from_the_first_holding() {
    let f = |_: &str| "sqlite::memory:".to_string();
    body(&f("a"), &f("b"), &f("d"), &f("n")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_with_a_second_device_voice_has_its_window_from_the_first_holding_on_postgres() {
    let Some((admin, names, d)) = pg_dbs(1).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let out = tokio::task::LocalSet::new()
        .run_until({
            let d = d.clone();
            async move {
                tokio::task::spawn_local(async move {
                    body(
                        "sqlite::memory:",
                        "sqlite::memory:",
                        "sqlite::memory:",
                        &d[0],
                    )
                    .await
                })
                .await
            }
        })
        .await;
    drop_dbs(&admin, names).await;
    out.expect("the postgres leg ran");
}
