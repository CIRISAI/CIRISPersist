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

use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, propose_member, Change,
    Founder, Founding, GroupKind, Pen, Proposal, RoomVoice,
};
use ciris_persist::ask::seats::{concluded_room, group_id32, AskError};
use ciris_persist::federation::edition2::names::RowId;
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

/// P's seated second device D1 (`b`) and a second founder R1: the drafting
/// pen for P signing with D1's key.
async fn device_pen_world(dsn: &str) -> (RosterWorld, Person, Pen) {
    let p = roster_world(dsn).await;
    let r1 = person(dsn).await;
    put(
        &p.a.engine,
        &r1.record,
        "step 1: the second founder's record",
    )
    .await;
    let pen = Pen {
        kid: p.b.pen.kid,
        iss: p.a.pen.iss.clone(),
    };
    (p, r1, pen)
}

fn founding_of<'a>(founders: &'a [Founder], nonce: &'a [u8; 32]) -> Founding<'a> {
    Founding {
        kind: GroupKind::Community,
        name: "by-a-device",
        founders,
        duty_holders: &[],
        consensus_protocol: "majority",
        founded_at_ms: 1000,
        nonce,
        membership: None,
        cites: &[],
        voice: None,
    }
}

/// The producer refuses to found a room for P with a later device's key.
async fn second_device_founding_is_refused_body(dsn: &str) {
    let (p, r1, pen) = device_pen_world(dsn).await;
    let founders = [&p.a, &r1].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let err = found_room(&pen, &founding_of(&founders, &fresh()))
        .expect_err("a founder is listed by their own key's signature");
    let text = format!("{err}");
    assert!(
        text.contains("first key") && text.contains("invite"),
        "the refusal says what to do: {text}"
    );
}

/// P's first key signs the founding, D1 and R1 voice it: both founders are
/// listed.
async fn second_device_founds_with_the_first_key_body(dsn: &str) {
    let (p, r1, _) = device_pen_world(dsn).await;
    let founders = [&p.a, &r1].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let founded = found_room(&p.a.pen, &founding_of(&founders, &fresh()))
        .expect("step 2: the founding drafts");
    let fa = sign(&p.a, &founded.draft).await;
    let fd = sign(
        &p.b,
        &further_voice(
            &fa,
            &Pen {
                kid: p.b.pen.kid,
                iss: p.a.pen.iss.clone(),
            },
        )
        .unwrap(),
    )
    .await;
    let fb = sign(&r1, &further_voice(&fa, &r1.pen).unwrap()).await;
    for (st, step) in [
        (&fa, "step 3: P's first key's founding"),
        (&fd, "step 4: the second device's voice"),
        (&fb, "step 5: the other founder's voice"),
    ] {
        put(&p.a.engine, st, step).await;
    }
    let dir = p.a.engine.federation_directory();
    let gid = group_id32(&founded.group).expect("group id");
    let room = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("step 6: the room reads");
    assert_eq!(
        room.roster().clone(),
        [p.a.pen.iss.clone(), r1.pen.iss.clone()].into(),
        "the roster lists both founders"
    );
}

/// A row someone else finished: the second device alone signed for P. The
/// room reads, and P is not listed.
async fn second_device_founds_alone_body(dsn: &str) {
    let (p, r1, pen) = device_pen_world(dsn).await;
    let founders = [&p.a, &r1].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    // The producer refuses this pen, so the row is drafted by P's own pen
    // and drafted again for the device's.
    let nonce = fresh();
    let founded = found_room(&p.a.pen, &founding_of(&founders, &nonce)).expect("founding drafts");
    let d = redraft(
        &pen,
        &founded.draft,
        &founded.group,
        "scores",
        "group:roster",
        |_| {},
    );
    let fa = sign(&p.b, &d).await;
    let fb = sign(&r1, &further_voice(&fa, &r1.pen).unwrap()).await;
    put(&p.a.engine, &fa, "step 1: the device's founding for P").await;
    put(&p.a.engine, &fb, "step 2: the other founder's voice").await;
    let dir = p.a.engine.federation_directory();
    let gid = group_id32(&founded.group).expect("group id");
    let room = concluded_room(dir.as_ref(), &gid)
        .await
        .expect("step 3: the room reads");
    assert_eq!(
        room.roster().clone(),
        [r1.pen.iss.clone()].into(),
        "the person whose later device signed is not listed"
    );
}

/// How the invited person accepts: with their first key (the control), or
/// with a later device naming no head, or the newest head of their list.
#[derive(Clone, Copy, Debug)]
enum Accepts {
    FirstKey,
    LaterDevicePublic,
    LaterDeviceRoster,
    /// A later device accepts, then the person removes that device by a row
    /// that does not have the acceptance in its past.
    LaterDeviceThenRemoved,
}

/// R1 founds the room and invites P; P accepts as `how` and R1 counts the
/// widening. Returns whether the room then lists P, and whether the room's
/// reading presents the row that added the accepting device to P's list.
async fn invited_person_accepts(dsn: &str, how: Accepts) -> (bool, bool) {
    let (p, r1, pen) = device_pen_world(dsn).await;
    let founders = [Founder {
        key: r1.pen.iss.clone(),
        role: None,
    }];
    let founded = found_room(&r1.pen, &founding_of(&founders, &fresh())).expect("founding drafts");
    let fa = sign(&r1, &founded.draft).await;
    let founding = RowId::of_statement(&fa).unwrap();
    put(&p.a.engine, &fa, "step 1: R1's founding").await;
    let prop = propose_member(
        &r1.pen,
        &p.a.pen.iss,
        &Proposal {
            kind: GroupKind::Community,
            group: &founded.group,
            head: &founding.0,
            role: None,
            asserted_at_ms: 1_200,
            expires_at_ms: 9_000_000,
            voice: RoomVoice::Public,
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        },
    )
    .expect("proposal");
    let prop_st = sign(&r1, &prop).await;
    let prop_row = RowId::of_statement(&prop_st).unwrap();
    put(&p.a.engine, &prop_st, "step 2: R1's invitation").await;
    let head = p.d1_add.0;
    let (accepting_pen, signer, voice) = match how {
        Accepts::FirstKey => (p.a.pen.clone(), &p.a, RoomVoice::Public),
        Accepts::LaterDevicePublic | Accepts::LaterDeviceThenRemoved => {
            (pen, &p.b, RoomVoice::Public)
        }
        Accepts::LaterDeviceRoster => (pen, &p.b, RoomVoice::Roster(&head, &[])),
    };
    let acc = accept_invitation(
        &accepting_pen,
        GroupKind::Community,
        &founded.group,
        &prop_row.0,
        None,
        &voice,
        &[],
        // After D1's add (2_000): a device signs from its addition on.
        2_100,
    )
    .expect("acceptance");
    let acc_st = sign(signer, &acc).await;
    let acc_row = RowId::of_statement(&acc_st).unwrap();
    put(&p.a.engine, &acc_st, "step 3: P's acceptance").await;
    if matches!(how, Accepts::LaterDeviceThenRemoved) {
        use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
        let ev = evict_device(
            &p.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &p.a.pen.iss,
                occurrence_key_id: &p.b.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: 2_150,
                effective_at_ms: 2_150,
                head: &head,
                further_heads: &[],
                cites: &[RowId::of_statement(&p.b_record).unwrap().0, p.d1_add.0],
                trusted_through: &[],
                asserted_at_ms: 2_150,
            },
        )
        .expect("eviction");
        let ev_st = sign(&p.a, &ev).await;
        put(
            &p.a.engine,
            &ev_st,
            "step 3b: P removes the device, acceptance not in its past",
        )
        .await;
    }
    let wid = counted_widening(
        &r1.pen,
        &Change {
            kind: GroupKind::Community,
            group: &founded.group,
            member: &p.a.pen.iss,
            head: &founding.0,
            further_heads: &[],
            effective_at_ms: 2_200,
            asserted_at_ms: 2_200,
            voice: RoomVoice::Public,
            voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
        },
        &acc_row.0,
        None,
        2_200,
    )
    .expect("widening");
    let wid_st = sign(&r1, &wid).await;
    put(&p.a.engine, &wid_st, "step 4: R1's counted widening").await;
    let dir = p.a.engine.federation_directory();
    let gid = group_id32(&founded.group).expect("group id");
    let (listed, presents_add) = match concluded_room(dir.as_ref(), &gid).await {
        Ok(room) => {
            let why = ciris_persist::ask::voice_gate::why(dir.as_ref(), &acc_row)
                .await
                .expect("why");
            println!(
                "PRINT {how:?}: the acceptance is presented {}; its voices read {why:?}",
                room.presented().rows().iter().any(|r| r.id == acc_row)
            );
            for r in room.presented().rows() {
                if r.id == acc_row || r.id == RowId::of_statement(&wid_st).unwrap() {
                    println!(
                        "PRINT {how:?}: row {} kind {:?} answers {:?} of {:?} obj {:?} scope {:?} names {} the acceptance",
                        if r.id == acc_row { "acceptance" } else { "widening" },
                        r.seat.kind,
                        r.seat.answers,
                        r.seat.of_row,
                        r.seat.obj,
                        r.seat.scope,
                        if r.names.contains(&acc_row) { "has" } else { "lacks" },
                    );
                }
            }
            (
                room.roster().contains(&p.a.pen.iss),
                room.presented().rows().iter().any(|r| r.id == p.d1_add),
            )
        }
        Err(e) => {
            println!("PRINT {how:?}: no room: {e:?}");
            (false, false)
        }
    };
    println!("PRINT {how:?}: listed {listed}, presents the device's add {presents_add}");
    (listed, presents_add)
}

async fn invited_first_key_body(dsn: &str) {
    assert!(
        invited_person_accepts(dsn, Accepts::FirstKey).await.0,
        "the person's first key accepts: listed"
    );
}

// Pin step: when the pinned Kernel lists a person whose later device
// accepts, these two run un-ignored, and the `found_room` doc sentence
// about an acceptance from a later device goes back in.
async fn invited_later_device_public_body(dsn: &str) {
    assert!(
        invited_person_accepts(dsn, Accepts::LaterDevicePublic)
            .await
            .0,
        "a later device of the invited person accepts: listed"
    );
}

async fn invited_later_device_roster_body(dsn: &str) {
    assert!(
        invited_person_accepts(dsn, Accepts::LaterDeviceRoster)
            .await
            .0,
        "a later device naming the roster head accepts: listed"
    );
}

async fn invited_later_device_removed_body(dsn: &str) {
    // Kernel 0.7.4: a seat a device accepted stands unless its removal has
    // the acceptance in its past; it ends when the person leaves.
    assert!(
        invited_person_accepts(dsn, Accepts::LaterDeviceThenRemoved)
            .await
            .0,
        "an acceptance the removal of its device does not have in its past: listed"
    );
}

/// The room's reading presents the row that added the accepting device to the
/// person's list, whether the acceptance names a list head or none.
async fn later_device_acceptance_presents_its_add_body(dsn: &str) {
    for how in [Accepts::LaterDevicePublic, Accepts::LaterDeviceRoster] {
        assert!(
            invited_person_accepts(dsn, how).await.1,
            "{how:?}: the reading presents the row that added the device"
        );
    }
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
    sqlite_a_founding_for_a_person_by_a_later_device_is_refused,
    postgres_a_founding_for_a_person_by_a_later_device_is_refused,
    second_device_founding_is_refused_body
);
both!(
    sqlite_a_room_founded_with_the_persons_first_key_lists_both_founders,
    postgres_a_room_founded_with_the_persons_first_key_lists_both_founders,
    second_device_founds_with_the_first_key_body
);
both!(
    sqlite_a_room_founded_by_a_later_device_alone_lists_the_other_founder,
    postgres_a_room_founded_by_a_later_device_alone_lists_the_other_founder,
    second_device_founds_alone_body
);
both!(
    sqlite_a_founding_whose_id_does_not_recompute_is_no_candidate,
    postgres_a_founding_whose_id_does_not_recompute_is_no_candidate,
    mismatched_id_body
);
both!(
    sqlite_an_invited_person_accepting_with_the_first_key_is_listed,
    postgres_an_invited_person_accepting_with_the_first_key_is_listed,
    invited_first_key_body
);
both!(
    sqlite_an_invited_person_accepting_on_a_later_device_naming_no_head,
    postgres_an_invited_person_accepting_on_a_later_device_naming_no_head,
    invited_later_device_public_body
);
both!(
    sqlite_an_invited_person_accepting_on_a_later_device_naming_the_roster_head,
    postgres_an_invited_person_accepting_on_a_later_device_naming_the_roster_head,
    invited_later_device_roster_body
);
both!(
    sqlite_an_acceptance_beside_its_devices_removal_keeps_the_seat,
    postgres_an_acceptance_beside_its_devices_removal_keeps_the_seat,
    invited_later_device_removed_body
);
both!(
    sqlite_a_later_devices_acceptance_presents_the_row_that_added_it,
    postgres_a_later_devices_acceptance_presents_the_row_that_added_it,
    later_device_acceptance_presents_its_add_body
);
