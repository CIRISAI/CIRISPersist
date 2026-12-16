//! A room's founding row is a candidate for its id only where the id
//! recomputes from the row's own members, time and nonce and a listed member
//! signed it (`ask::seats`): every row is made by a producer, signed by a
//! person's own key and put through the statement door; every answer is the
//! crate's. A copy that no listed member signed is drafted from the founding
//! producer's draft with one member changed (no producer states it) and
//! signed with the same helper.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::produce::{found_room, further_voice, Founder, Founding, GroupKind, Pen};
use ciris_persist::ask::seats::{concluded_room, group_id32, AskError};
use uw::*;

/// A copy of the founding with the name changed, signed by `signer` under
/// `pen`.
async fn copy_named(w: &World, signer: &Person, pen: &Pen, name: &str) -> Vec<u8> {
    let d = redraft(pen, &w.founding, &w.group, "scores", "group:roster", |m| {
        set_member(m, "name", t(name));
    });
    sign(signer, &d).await
}

async fn copy_no_member_signed_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let copy = copy_named(&w, &w.x, &w.x.pen, "a copy").await;
    w.put(&copy, "step 1: X's copy of the founding").await;
    assert_eq!(
        w.both().await,
        before,
        "a founding row no listed member signed is no candidate for the room's id"
    );
}

async fn rival_by_member_body(dsn: &str) {
    let w = world(dsn).await;
    assert_eq!(w.room().await.expect("step 1: the room reads").len(), 3);
    let rival = copy_named(&w, &w.ra, &w.ra.pen, "a rival").await;
    w.put(&rival, "step 2: a listed member's second founding")
        .await;
    assert!(
        matches!(w.room().await, Err(AskError::Rivals(_))),
        "two founding rows signed by listed members stay rivals"
    );
}

async fn second_device_founds_body(dsn: &str) {
    let p = roster_world(dsn).await;
    let r1 = person(dsn).await;
    put(
        &p.a.engine,
        &r1.record,
        "step 1: the second founder's record",
    )
    .await;
    // D1 (`b`) is P's seated second device: it signs the founding for P.
    let pen = Pen {
        kid: p.b.pen.kid,
        iss: p.a.pen.iss.clone(),
    };
    let founders = [&p.a, &r1].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let founded = found_room(
        &pen,
        &Founding {
            kind: GroupKind::Community,
            name: "by-a-device",
            founders: &founders,
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("step 2: the founding drafts");
    let fa = sign(&p.b, &founded.draft).await;
    let fb = sign(&r1, &further_voice(&fa, &r1.pen).unwrap()).await;
    put(&p.a.engine, &fa, "step 3: the device's founding for P").await;
    put(&p.a.engine, &fb, "step 4: the other founder's voice").await;
    let dir = p.a.engine.federation_directory();
    let gid = group_id32(&founded.group).expect("group id");
    let room = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("step 5: a room founded by a listed person's second device reads");
    assert_eq!(
        room.roster().clone(),
        [p.a.pen.iss.clone(), r1.pen.iss.clone()].into(),
        "the roster lists the founders"
    );
}

async fn mismatched_id_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    // The id of a room founded with another nonce.
    let other = found_room(
        &w.ra.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "stood-behind",
            founders: &[Founder {
                key: w.ra.pen.iss.clone(),
                role: None,
            }],
            duty_holders: &[],
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("step 1: the other founding drafts")
    .group;
    let d = redraft(
        &w.ra.pen,
        &w.founding,
        &other,
        "scores",
        "group:roster",
        |m| {
            set_member(m, "group", t(&other));
            set_member(m, "community_id", t(&other));
        },
    );
    let st = sign(&w.ra, &d).await;
    assert!(
        door(w.engine(), &st).await.is_err(),
        "step 2: a founding whose id does not recompute from its own members is no row"
    );
    assert_eq!(
        w.both().await,
        before,
        "a founding whose id does not recompute is no candidate"
    );
}

both!(
    sqlite_a_founding_row_no_listed_member_signed_is_no_candidate_for_the_rooms_id,
    postgres_a_founding_row_no_listed_member_signed_is_no_candidate_for_the_rooms_id,
    copy_no_member_signed_body
);
both!(
    sqlite_two_founding_rows_signed_by_listed_members_stay_rivals,
    postgres_two_founding_rows_signed_by_listed_members_stay_rivals,
    rival_by_member_body
);
both!(
    sqlite_a_room_founded_by_a_listed_persons_second_device_reads,
    postgres_a_room_founded_by_a_listed_persons_second_device_reads,
    second_device_founds_body
);
both!(
    sqlite_a_founding_whose_id_does_not_recompute_is_no_candidate,
    postgres_a_founding_whose_id_does_not_recompute_is_no_candidate,
    mismatched_id_body
);
