//! A change of a device list does not wait for rows it only names as trusted
//! (`ask::seats`): every row is made by a producer, signed by a person's own
//! key and put through the statement door; every answer is the crate's.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;
#[path = "common/verdict_log.rs"]
mod verdict_log;

use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::occurrence_plan::plan_evictions;
use ciris_persist::ask::produce::{
    device_grant, evict_device, BindingScope, DeviceGrant, Eviction, GrantPlacement, Pen,
};
use ciris_persist::ask::seats::devices_of;
use ciris_persist::ask::seats::{person_keys, person_keys_read, AskError, PersonKeys};
use ciris_persist::federation::edition2::names::RowId;
use std::collections::BTreeSet;
use uw::*;

fn keys(ps: &[&Person]) -> BTreeSet<String> {
    ps.iter().map(|p| p.pen.iss.clone()).collect()
}

async fn read(w: &RosterWorld) -> Result<BTreeSet<String>, AskError> {
    let dir = w.a.engine.federation_directory();
    person_keys(dir.as_ref(), &w.a.pen.iss).await
}

async fn read_with_left_out(w: &RosterWorld) -> PersonKeys {
    let dir = w.a.engine.federation_directory();
    person_keys_read(dir.as_ref(), &w.a.pen.iss)
        .await
        .unwrap_or_else(|e| panic!("the list reads: {e:?}"))
}

/// The removal `ev` is left out, the list stays as it was, and once the row
/// it waits on is held the removed key is off the list.
async fn removal_waits_by_itself(
    w: &RosterWorld,
    ev: &RowId,
    missing: &RowId,
    row: &[u8],
    key_goes: bool,
) {
    let got = read_with_left_out(w).await;
    assert_eq!(
        got.keys,
        keys(&[&w.a, &w.b, &w.d2]),
        "the removed key stays on the list until the row is held"
    );
    let left = got.left_out.iter().find(|l| l.row == *ev);
    assert!(
        left.is_some_and(|l| l.lacks.contains(missing)),
        "the removal is reported with the row it waits on: {:?}",
        got.left_out
    );
    put(&w.a.engine, row, "the row arrives").await;
    let got = read_with_left_out(w).await;
    if key_goes {
        assert_eq!(got.keys, keys(&[&w.a, &w.b]), "the key is off the list");
    }
    assert!(
        got.left_out.iter().all(|l| l.row != *ev),
        "nothing is left out: {:?}",
        got.left_out
    );
}

/// A grant D2 signs as the person, naming `head` where given: a row of the
/// removed device (drafted and signed; held only where the test puts it).
async fn grant_of_d2(w: &RosterWorld, head: Option<[u8; 32]>, at: u64) -> (Vec<u8>, RowId) {
    let pen = Pen {
        kid: w.d2.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    let delegate = w.b.pen.iss.clone();
    let d = device_grant(
        &pen,
        &DeviceGrant {
            delegate: &delegate,
            scope: &["read:feed"],
            purpose: Some("goal"),
            valid_from_ms: None,
            valid_until_ms: 9_999_999_999_999,
            at: BindingScope::SelfScope,
            head: head.as_ref(),
            asserted_at_ms: at,
        },
    )
    .expect("grant draft");
    let st = sign(&w.d2, &d).await;
    let id = RowId::of_statement(&st).expect("id");
    (st, id)
}

/// A, D1 and D2 seated (D1's assent), and the number of the assent.
async fn three_devices(dsn: &str) -> (RosterWorld, RowId) {
    verdict_log::init();
    let w = roster_world(dsn).await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    let yes_id = put(&w.a.engine, &yes, "D1 seats D2").await;
    assert_eq!(
        read(&w).await.expect("the person reads"),
        keys(&[&w.a, &w.b, &w.d2]),
        "three devices"
    );
    (w, yes_id)
}

/// The person's eviction of D2 naming `head` and `trusted`, put (not landed).
async fn evict(w: &RosterWorld, yes_id: &RowId, head: &RowId, trusted: &[[u8; 32]]) -> RowId {
    evict_further(w, yes_id, head, &[], trusted).await
}

async fn evict_further(
    w: &RosterWorld,
    yes_id: &RowId,
    head: &RowId,
    further: &[[u8; 32]],
    trusted: &[[u8; 32]],
) -> RowId {
    evict_cites(w, &[yes_id.0], head, further, trusted).await
}

async fn evict_cites(
    w: &RosterWorld,
    answers: &[[u8; 32]],
    head: &RowId,
    further: &[[u8; 32]],
    trusted: &[[u8; 32]],
) -> RowId {
    let mut cites = vec![RowId::of_statement(&w.a.record).unwrap().0];
    cites.extend_from_slice(answers);
    let at = u64::try_from(now_ms()).unwrap() + 5_000;
    let st = sign(
        &w.a,
        &evict_device(
            &w.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.a.pen.iss,
                occurrence_key_id: &w.d2.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &head.0,
                further_heads: further,
                cites: &cites,
                trusted_through: trusted,
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    put(&w.a.engine, &st, "the eviction of D2").await
}

async fn land(w: &RosterWorld, ev: &RowId) {
    let assent = w.vote(&w.b, VoteState::Assent, ev).await;
    put(&w.a.engine, &assent, "D1's assent lands the eviction").await;
}

// ---- the removal counts although a trusted row is not held -------------------

/// The removal names one held row and one the reader does not hold.
async fn unheld_trusted_row(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let held = RowId::of_statement(&w.d2_record).unwrap();
    let missing_st = w.vote(&w.d2, VoteState::Assent, &w.prop).await;
    let missing = RowId::of_statement(&missing_st).unwrap();
    let ev = evict(&w, &yes_id, &w.prop, &[held.0, missing.0]).await;
    land(&w, &ev).await;
    let got = read(&w).await;
    assert_eq!(
        got.expect("the list reads"),
        keys(&[&w.a, &w.b]),
        "two devices"
    );
    put(&w.a.engine, &missing_st, "the missing row arrives").await;
    assert_eq!(
        read(&w).await.expect("the list reads"),
        keys(&[&w.a, &w.b]),
        "two devices once the row has arrived"
    );
}

/// The named row is held and its own past is not.
async fn held_row_with_unheld_past(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let (_, gone) = grant_of_d2(&w, None, 3_000).await;
    let st = w.vote(&w.d2, VoteState::Assent, &gone).await;
    let row = put(&w.a.engine, &st, "a row of D2 naming a row not held").await;
    let ev = evict(&w, &yes_id, &w.prop, &[row.0]).await;
    land(&w, &ev).await;
    assert_eq!(
        read(&w).await.expect("the list reads"),
        keys(&[&w.a, &w.b]),
        "two devices"
    );
}

/// The same removal naming only a held row lands: the list has two devices.
async fn held_trusted_row_only(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let held = RowId::of_statement(&w.d2_record).unwrap();
    let ev = evict(&w, &yes_id, &w.prop, &[held.0]).await;
    land(&w, &ev).await;
    assert_eq!(
        read(&w).await.expect("the list reads"),
        keys(&[&w.a, &w.b]),
        "two devices"
    );
}

// ---- what is still waited for ------------------------------------------------

/// The removal's head is a real list place (a counted add of a fourth device)
/// that is not held yet: the removal is left out by itself and reported, D2
/// stays; once the place is held the removal counts.
async fn unheld_head(dsn: &str) {
    use ciris_persist::ask::produce::{further_voice, occurrence, Occurrence};
    let (w, yes_id) = three_devices(dsn).await;
    let d4 = person(dsn).await;
    put(&w.a.engine, &d4_record(&w, &d4).await, "D4's record").await;
    let at = u64::try_from(now_ms()).unwrap() + 2_000;
    let add = sign(
        &w.a,
        &occurrence(
            &w.a.pen,
            &Occurrence {
                // D2's place stands by D1's yes: the add built on it names it.
                cites: &[yes_id.0],
                ..add_at(&w.a, &w.prop, &d4, at)
            },
        )
        .unwrap(),
    )
    .await;
    let add_id = RowId::of_statement(&add).unwrap();
    let cosign = sign(&d4, &further_voice(&add, &d4.pen).unwrap()).await;
    let yes4 = w.vote(&w.b, VoteState::Assent, &add_id).await;
    let yes4_id = RowId::of_statement(&yes4).unwrap();
    let ev = evict_cites(&w, &[yes_id.0, yes4_id.0], &add_id, &[], &[]).await;
    land(&w, &ev).await;
    // D4 answers after its addition: a device's row dated before the row that
    // added it is not proven (63.1.0), and waits.
    let d4_yes = {
        let dir = w.a.engine.federation_directory();
        let d = ciris_persist::ask::moderation::roster_vote(
            dir.as_ref(),
            &d4.pen,
            VoteState::Assent,
            &w.a.pen.iss,
            &ev.0,
            &w.a.pen.iss,
            None,
            at + 1_000,
        )
        .await
        .expect("vote draft");
        sign(&d4, &d).await
    };
    put(&w.a.engine, &d4_yes, "D4's assent to the removal").await;
    let got = read_with_left_out(&w).await;
    assert_eq!(
        got.keys,
        keys(&[&w.a, &w.b, &w.d2]),
        "D2 stays on the list until the place is held"
    );
    assert!(
        got.left_out
            .iter()
            .any(|l| l.row == ev && l.lacks.contains(&add_id)),
        "the removal is reported with the row it waits on: {:?}",
        got.left_out
    );
    put(&w.a.engine, &add, "the add arrives").await;
    put(&w.a.engine, &cosign, "D4 cosigns").await;
    put(&w.a.engine, &yes4, "D1 assents to the add").await;
    let got = read_with_left_out(&w).await;
    assert_eq!(got.keys, keys(&[&w.a, &w.b, &d4]), "the removal counts");
    assert!(
        got.left_out.iter().all(|l| l.row != ev),
        "nothing is left out: {:?}",
        got.left_out
    );
}

/// An id named under `trusted_through` AND under another role still waits.
async fn trusted_and_cited(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let missing_st = w.vote(&w.d2, VoteState::Assent, &w.prop).await;
    let missing = RowId::of_statement(&missing_st).unwrap();
    let at = u64::try_from(now_ms()).unwrap() + 5_000;
    let st = sign(
        &w.a,
        &evict_device(
            &w.a.pen,
            &Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &w.a.pen.iss,
                occurrence_key_id: &w.d2.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &w.prop.0,
                further_heads: &[],
                cites: &[
                    RowId::of_statement(&w.a.record).unwrap().0,
                    yes_id.0,
                    missing.0,
                ],
                trusted_through: &[missing.0],
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    let ev = put(&w.a.engine, &st, "the eviction").await;
    land(&w, &ev).await;
    removal_waits_by_itself(&w, &ev, &missing, &missing_st, true).await;
}

/// An id the removal trusts and a row of a device that stays names as its HEAD:
/// that row waits by itself, the removal counts.
async fn trusted_and_named_by_another_row(dsn: &str) {
    use ciris_persist::ask::produce::{key_record, occurrence, KeyRecord};
    let (w, yes_id) = three_devices(dsn).await;
    let missing_st = w.vote(&w.d2, VoteState::Assent, &w.prop).await;
    let missing = RowId::of_statement(&missing_st).unwrap();
    // The person adds a fourth device, naming the missing row as its head.
    let d4 = person(dsn).await;
    let rec = sign(
        &d4,
        &key_record(&KeyRecord {
            key: &d4.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&w.a.pen.iss),
        })
        .unwrap(),
    )
    .await;
    put(&w.a.engine, &rec, "the fourth device's record").await;
    let add = sign(
        &w.a,
        &occurrence(&w.a.pen, &add_at(&w.a, &missing, &d4, 4_000)).unwrap(),
    )
    .await;
    let add_id = put(&w.a.engine, &add, "the person's add of a fourth device").await;
    let ev = evict(&w, &yes_id, &w.prop, &[missing.0]).await;
    land(&w, &ev).await;
    let got = read_with_left_out(&w).await;
    assert_eq!(
        got.keys,
        keys(&[&w.a, &w.b]),
        "the removal counts: it names the id only as trusted"
    );
    let left = got.left_out.iter().find(|l| l.row == add_id);
    assert!(
        left.is_some_and(|l| l.lacks.contains(&missing)),
        "the row that names the id as its head waits by itself: {:?}",
        got.left_out
    );
}

/// The removed device signs a row T for the person's phone only, and a second
/// row naming T for everyone: a reader that has the second row and never T
/// still reads the removal.
async fn second_row_names_the_trusted_row(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let t_st = w.vote(&w.d2, VoteState::Assent, &w.prop).await;
    let t = RowId::of_statement(&t_st).unwrap();
    let second = w.vote(&w.d2, VoteState::Assent, &t).await;
    put(
        &w.a.engine,
        &second,
        "D2's second row, naming the trusted row",
    )
    .await;
    let ev = evict(&w, &yes_id, &w.prop, &[t.0]).await;
    land(&w, &ev).await;
    assert_eq!(
        read(&w).await.expect("the list reads"),
        keys(&[&w.a, &w.b]),
        "the removed device's second row does not hold up its removal"
    );
}

/// A key's own end naming an unheld id under `trusted_through`, in a room the
/// key has no seat in.
async fn key_revocation_names_an_unheld_row(dsn: &str) {
    use ciris_persist::ask::produce::{revoke_key, KeyRevocation};
    let w = world(dsn).await;
    let rev = sign(
        &w.x,
        &revoke_key(
            &w.x.pen,
            &KeyRevocation {
                revoked_key: &w.x.pen.iss,
                revoked_after_ms: Some(T0),
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[NOBODY],
                asserted_at_ms: T0 + 1_000,
            },
        )
        .unwrap(),
    )
    .await;
    w.put(&rev, "X's end naming a row nobody holds").await;
    let room = w.room().await;
    assert!(
        room.is_ok(),
        "a key's end naming an unheld row stops no room it has no seat in: {room:?}"
    );
}

/// A device on the list revokes its own key; it names `trusted` as trusted.
async fn self_revocation(dsn: &str, trusted: &[[u8; 32]]) -> BTreeSet<String> {
    use ciris_persist::ask::produce::{revoke_key, KeyRevocation};
    let (w, _) = three_devices(dsn).await;
    let at = u64::try_from(now_ms()).unwrap() + 5_000;
    let rev = sign(
        &w.d2,
        &revoke_key(
            &w.d2.pen,
            &KeyRevocation {
                revoked_key: &w.d2.pen.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: trusted,
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    put(&w.a.engine, &rev, "D2 revokes its own key").await;
    read(&w).await.unwrap_or_else(|e| panic!("the list: {e:?}"))
}

/// A key on the list ends itself, naming a row nobody holds: the key is gone.
async fn live_key_ends_itself_naming_an_unheld_row(dsn: &str) {
    let got = self_revocation(dsn, &[NOBODY]).await;
    let (w, _) = three_devices(dsn).await;
    assert!(
        !got.contains(&w.d2.pen.iss) || got.len() == 2,
        "the key that ended itself is off the list: {got:?}"
    );
    assert_eq!(got.len(), 2, "two devices remain: {got:?}");
}

/// The same end naming nothing: the control.
async fn live_key_ends_itself(dsn: &str) {
    let got = self_revocation(dsn, &[]).await;
    assert_eq!(got.len(), 2, "two devices remain: {got:?}");
}

/// How the removed device's row names the id nobody holds.
#[derive(Clone, Copy)]
enum Names {
    Head,
    Prev,
}

/// A row of the list signed by D2: an add of a fourth key whose parent is an
/// id nobody holds, named as its head or under `refs.prev`.
/// After every device's add (the world dates them now): a device signs from
/// its addition on.
fn later_ms() -> u64 {
    u64::try_from(now_ms()).unwrap() + 4_000
}

async fn row_with_unheld_parent(w: &RosterWorld, dsn: &str, how: Names) -> Option<Vec<u8>> {
    use ciris_persist::ask::produce::{key_record, occurrence, KeyRecord};
    let d4 = person(dsn).await;
    let rec = sign(
        &d4,
        &key_record(&KeyRecord {
            key: &d4.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&w.a.pen.iss),
        })
        .unwrap(),
    )
    .await;
    put(&w.a.engine, &rec, "the fourth key's record").await;
    let pen = Pen {
        kid: w.d2.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    let invented = RowId([0xB7; 32]);
    let real = RowId::of_statement(&w.a.record).unwrap();
    let head = if matches!(how, Names::Head) {
        &invented
    } else {
        &real
    };
    let d = occurrence(&pen, &add_at(&w.a, head, &d4, later_ms())).unwrap();
    let d = if matches!(how, Names::Prev) {
        try_redraft(
            &pen,
            &d,
            &d4.pen.iss,
            "scores",
            ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
            |m| {
                use ciris_verify_core::cde::Value;
                for (k, v) in m.iter_mut() {
                    if matches!(k, Value::Text(t) if t == "refs") {
                        if let Value::Map(r) = v {
                            r.push((
                                Value::Text("prev".into()),
                                ciris_verify_core::edition2::row_ref(&invented.0),
                            ));
                            r.sort_by_key(|(a, _)| ciris_verify_core::cde::encode(a));
                        }
                    }
                }
            },
        )
        .ok()?
    } else {
        d
    };
    Some(sign(&w.d2, &d).await)
}

async fn lost_device_row(dsn: &str, how: Names, before: bool) {
    let (w, yes_id) = three_devices(dsn).await;
    let row = row_with_unheld_parent(&w, dsn, how).await;
    let row = row.expect("the drafter takes this shape");
    if before {
        let out = door(&w.a.engine, &row).await;
        assert!(out.is_ok(), "the door keeps the row: {out:?}");
    }
    let ev = evict(&w, &yes_id, &w.prop, &[]).await;
    land(&w, &ev).await;
    if !before {
        let out = door(&w.a.engine, &row).await;
        assert!(out.is_ok(), "the door keeps the row: {out:?}");
    }
    let got = read(&w).await;
    let list = got.unwrap_or_else(|e| panic!("the list says: {e:?}"));
    assert!(
        !list.contains(&w.d2.pen.iss),
        "a list row with an unheld parent does not hold up the other changes: {list:?}"
    );
}

async fn unheld_head_before(dsn: &str) {
    lost_device_row(dsn, Names::Head, true).await;
}
async fn unheld_head_after(dsn: &str) {
    lost_device_row(dsn, Names::Head, false).await;
}
async fn unheld_prev_before(dsn: &str) {
    lost_device_row(dsn, Names::Prev, true).await;
}

/// The person's list, the row's reading and the removal's conclusion say the
/// same of a removal that trusts a row that never arrives.
async fn three_readings_agree(dsn: &str) {
    use ciris_persist::ask::seats::{row_concluded, row_reading};
    let (w, yes_id) = three_devices(dsn).await;
    let held = RowId::of_statement(&w.d2_record).unwrap();
    let missing_st = w.vote(&w.d2, VoteState::Assent, &w.prop).await;
    let missing = RowId::of_statement(&missing_st).unwrap();
    let ev = evict(&w, &yes_id, &w.prop, &[held.0, missing.0]).await;
    land(&w, &ev).await;
    let dir = w.a.engine.federation_directory();
    let list = read(&w).await;
    let concluded = row_concluded(dir.as_ref(), &ev).await;
    let reading = row_reading(dir.as_ref(), &ev).await;
    assert_eq!(list.expect("the list reads"), keys(&[&w.a, &w.b]));
    assert!(
        matches!(concluded, Ok(true)),
        "the removal concludes: {concluded:?}"
    );
    assert!(reading.is_ok(), "the row reads: {reading:?}");
}

both!(
    sqlite_a_removal_counts_though_a_trusted_row_is_not_held,
    postgres_a_removal_counts_though_a_trusted_row_is_not_held,
    unheld_trusted_row
);
both!(
    sqlite_a_removal_counts_though_a_trusted_row_has_an_unheld_past,
    postgres_a_removal_counts_though_a_trusted_row_has_an_unheld_past,
    held_row_with_unheld_past
);
both!(
    sqlite_a_removal_naming_a_held_row_lands,
    postgres_a_removal_naming_a_held_row_lands,
    held_trusted_row_only
);
both!(
    sqlite_an_id_a_removal_trusts_and_a_row_names_as_head_waits_by_itself,
    postgres_an_id_a_removal_trusts_and_a_row_names_as_head_waits_by_itself,
    trusted_and_named_by_another_row
);
both!(
    sqlite_the_list_the_row_and_the_conclusion_agree_on_a_removal_with_an_unheld_trusted_row,
    postgres_the_list_the_row_and_the_conclusion_agree_on_a_removal_with_an_unheld_trusted_row,
    three_readings_agree
);
both!(
    sqlite_a_second_row_naming_the_trusted_row_does_not_hold_up_the_removal,
    postgres_a_second_row_naming_the_trusted_row_does_not_hold_up_the_removal,
    second_row_names_the_trusted_row
);
both!(
    sqlite_a_key_end_naming_an_unheld_row_stops_no_room_it_has_no_seat_in,
    postgres_a_key_end_naming_an_unheld_row_stops_no_room_it_has_no_seat_in,
    key_revocation_names_an_unheld_row
);
both!(
    sqlite_a_live_key_that_ends_itself_naming_an_unheld_row_is_off_the_list,
    postgres_a_live_key_that_ends_itself_naming_an_unheld_row_is_off_the_list,
    live_key_ends_itself_naming_an_unheld_row
);
both!(
    sqlite_a_live_key_that_ends_itself_is_off_the_list,
    postgres_a_live_key_that_ends_itself_is_off_the_list,
    live_key_ends_itself
);
both!(
    sqlite_a_list_row_with_an_unheld_head_does_not_hold_up_the_other_changes_row_first,
    postgres_a_list_row_with_an_unheld_head_does_not_hold_up_the_other_changes_row_first,
    unheld_head_before
);
both!(
    sqlite_a_list_row_with_an_unheld_head_does_not_hold_up_the_other_changes_row_last,
    postgres_a_list_row_with_an_unheld_head_does_not_hold_up_the_other_changes_row_last,
    unheld_head_after
);
both!(
    sqlite_a_list_row_with_an_unheld_prev_does_not_hold_up_the_other_changes,
    postgres_a_list_row_with_an_unheld_prev_does_not_hold_up_the_other_changes,
    unheld_prev_before
);
both!(
    sqlite_a_removal_with_an_unheld_head_is_left_out_by_itself,
    postgres_a_removal_with_an_unheld_head_is_left_out_by_itself,
    unheld_head
);
both!(
    sqlite_an_id_a_removal_trusts_and_cites_is_waited_for_by_that_removal_only,
    postgres_an_id_a_removal_trusts_and_cites_is_waited_for_by_that_removal_only,
    trusted_and_cited
);

// ---- before the removal: the lost device is still on the list ----------------

#[derive(Clone, Copy, Debug)]
enum Bad {
    AddHead,
    AddPrev,
    Removal,
    KeyEnd,
    AddCite,
    StrangerCite,
    KeyEndOfA,
}

/// A row D2 signs in the person's name that names an id nobody holds.
async fn bad_row(w: &RosterWorld, dsn: &str, kind: Bad) -> Option<Vec<u8>> {
    use ciris_persist::ask::produce::{revoke_owner_binding, KeyRevocation};
    let invented = RowId([0xB7; 32]);
    let pen = Pen {
        kid: w.d2.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    match kind {
        Bad::AddHead => row_with_unheld_parent(w, dsn, Names::Head).await,
        Bad::AddPrev => row_with_unheld_parent(w, dsn, Names::Prev).await,
        Bad::Removal => {
            let at = u64::try_from(now_ms()).unwrap() + 4_000;
            let d = evict_device(
                &pen,
                &Eviction {
                    placement: GrantPlacement::SelfScope,
                    identity_key_id: &w.a.pen.iss,
                    occurrence_key_id: &w.b.pen.iss,
                    author: None,
                    for_key_id: None,
                    revoked_at_ms: at,
                    effective_at_ms: at,
                    head: &invented.0,
                    further_heads: &[],
                    cites: &[RowId::of_statement(&w.a.record).unwrap().0],
                    trusted_through: &[],
                    asserted_at_ms: at,
                },
            )
            .unwrap();
            Some(sign(&w.d2, &d).await)
        }
        Bad::KeyEnd => {
            let d = revoke_owner_binding(
                &pen,
                &KeyRevocation {
                    revoked_key: &w.b.pen.iss,
                    revoked_after_ms: Some(T0),
                    placement: GrantPlacement::SelfScope,
                    cites: &[],
                    trusted_through: &[],
                    asserted_at_ms: later_ms(),
                },
                &invented.0,
            )
            .unwrap();
            Some(sign(&w.d2, &d).await)
        }
        Bad::AddCite => {
            let d4 = person(dsn).await;
            put(&w.a.engine, &d4_record(w, &d4).await, "D4's record").await;
            Some(add_citing(w, &d4, &pen, &w.d2, later_ms()).await)
        }
        Bad::StrangerCite => stranger_add(w, dsn).await,
        Bad::KeyEndOfA => {
            let d = revoke_owner_binding(
                &pen,
                &KeyRevocation {
                    revoked_key: &w.a.pen.iss,
                    revoked_after_ms: Some(T0),
                    placement: GrantPlacement::SelfScope,
                    cites: &[],
                    trusted_through: &[],
                    asserted_at_ms: later_ms(),
                },
                &invented.0,
            )
            .unwrap();
            Some(sign(&w.d2, &d).await)
        }
    }
}

/// The lost device is still on the list and has signed a row that names an id
/// nobody holds. The list reads, the row is reported, the planner drafts the
/// removal at a head we hold, and the removal counts.
async fn lost_device_before_removal(dsn: &str, kind: Bad) {
    let (w, yes_id) = three_devices(dsn).await;
    if let Some(row) = bad_row(&w, dsn, kind).await {
        let out = door(&w.a.engine, &row).await;
        let id = RowId::of_statement(&row).unwrap();
        let why =
            ciris_persist::ask::voice_gate::why(w.a.engine.federation_directory().as_ref(), &id)
                .await
                .expect("why");
        println!("PRINT {kind:?}: the bad row reads {why:?}");
        if !matches!(kind, Bad::StrangerCite) {
            assert!(out.is_ok(), "the door keeps the row: {out:?}");
        }
    }
    let dir = w.a.engine.federation_directory();
    let devices = devices_of(
        dir.as_ref(),
        &w.a.pen.iss,
        false,
        ciris_persist::ask::seats::Reader::Everyone,
    )
    .await
    .unwrap_or_else(|e| panic!("the devices read: {e:?}"));
    assert_eq!(devices.len(), 3, "three devices: {devices:?}");
    let got = read_with_left_out(&w).await;
    assert_eq!(got.keys, keys(&[&w.a, &w.b, &w.d2]), "three devices");
    if matches!(kind, Bad::StrangerCite) {
        let invented = RowId([0xC9; 32]);
        assert!(
            got.left_out.iter().all(|l| !l.lacks.contains(&invented)),
            "a stranger's row is not the person's: {:?}",
            got.left_out
        );
        let owed =
            w.a.engine
                .owed_by(&w.a.pen.iss, &[], &[])
                .await
                .expect("owed_by reads");
        assert!(
            !owed.waiting.contains(&invented),
            "the person's node does not ask for a stranger's row: {:?}",
            owed.waiting
        );
    } else {
        assert!(
            !got.left_out.is_empty(),
            "the row is reported as missing something"
        );
    }
    let plan = plan_evictions(
        dir.as_ref(),
        &w.a.pen.iss,
        &[],
        std::slice::from_ref(&w.d2.pen.iss),
    )
    .await
    .unwrap_or_else(|e| panic!("the plan: {e:?}"));
    let wd = plan
        .withdrawals
        .iter()
        .find(|x| x.device == w.d2.pen.iss)
        .expect("a withdrawal of D2");
    assert!(!wd.heads.is_empty(), "the plan names a head");
    assert!(
        wd.heads.iter().all(|h| *h != [0xB7; 32]),
        "the head is one we hold"
    );
    let ev = evict(&w, &yes_id, &RowId(wd.heads[0]), &[]).await;
    land(&w, &ev).await;
    assert_eq!(
        read(&w).await.expect("the list reads"),
        keys(&[&w.a, &w.b]),
        "the removal counts"
    );
}

async fn before_add_head(dsn: &str) {
    lost_device_before_removal(dsn, Bad::AddHead).await;
}
async fn before_add_prev(dsn: &str) {
    lost_device_before_removal(dsn, Bad::AddPrev).await;
}
async fn before_removal_row(dsn: &str) {
    lost_device_before_removal(dsn, Bad::Removal).await;
}
async fn before_key_end(dsn: &str) {
    lost_device_before_removal(dsn, Bad::KeyEnd).await;
}

both!(
    sqlite_a_lost_devices_add_with_an_unheld_head_does_not_block_its_removal,
    postgres_a_lost_devices_add_with_an_unheld_head_does_not_block_its_removal,
    before_add_head
);
both!(
    sqlite_a_lost_devices_add_with_an_unheld_prev_does_not_block_its_removal,
    postgres_a_lost_devices_add_with_an_unheld_prev_does_not_block_its_removal,
    before_add_prev
);
both!(
    sqlite_a_lost_devices_removal_with_an_unheld_head_does_not_block_its_removal,
    postgres_a_lost_devices_removal_with_an_unheld_head_does_not_block_its_removal,
    before_removal_row
);
both!(
    sqlite_a_lost_devices_key_end_with_an_unheld_head_does_not_block_its_removal,
    postgres_a_lost_devices_key_end_with_an_unheld_head_does_not_block_its_removal,
    before_key_end
);

// ---- whose voice makes the list wait -----------------------------------------

/// A device record of a fourth key, held or not as the caller puts it.
async fn d4_record(w: &RosterWorld, d4: &Person) -> Vec<u8> {
    use ciris_persist::ask::produce::{key_record, KeyRecord};
    sign(
        d4,
        &key_record(&KeyRecord {
            key: &d4.key,
            identity_types: &["user"],
            asserted_at_ms: 1_000,
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(&w.a.pen.iss),
        })
        .unwrap(),
    )
    .await
}

/// An add of D4 under the person with a cite nobody holds, signed through
/// `pen` by `signer`.
async fn add_citing(w: &RosterWorld, d4: &Person, pen: &Pen, signer: &Person, at: u64) -> Vec<u8> {
    use ciris_persist::ask::produce::{occurrence, Occurrence};
    let real = RowId::of_statement(&w.a.record).unwrap();
    let invented = [0xC9u8; 32];
    let d = occurrence(
        pen,
        &Occurrence {
            cites: &[invented],
            ..add_at(&w.a, &real, d4, at)
        },
    )
    .unwrap();
    sign(signer, &d).await
}

/// A stranger signs with their own key and their own `iss`, writes the person
/// as author and cites a row nobody holds. `None` where the drafter refuses.
async fn stranger_add(w: &RosterWorld, dsn: &str) -> Option<Vec<u8>> {
    use ciris_persist::ask::produce::{occurrence, Occurrence};
    use ciris_verify_core::cde::Value;
    let stranger = person(dsn).await;
    put(&w.a.engine, &stranger.record, "the stranger's record").await;
    let d4 = person(dsn).await;
    put(&w.a.engine, &d4_record(w, &d4).await, "D4's record").await;
    let real = RowId::of_statement(&w.a.record).unwrap();
    let claims = Pen {
        kid: stranger.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    let base = occurrence(
        &claims,
        &Occurrence {
            cites: &[[0xC9u8; 32]],
            ..add_at(&w.a, &real, &d4, 4_000)
        },
    )
    .unwrap();
    let d = try_redraft(
        &stranger.pen,
        &base,
        &d4.pen.iss,
        "scores",
        ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        |m| set_member(m, "author", Value::Text(w.a.pen.iss.clone())),
    )
    .ok()?;
    Some(sign(&stranger, &d).await)
}

async fn a_strangers_row(dsn: &str) {
    let (w, _yes) = three_devices(dsn).await;
    let before = read(&w).await.expect("the list reads");
    if let Some(st) = stranger_add(&w, dsn).await {
        let _ = door(&w.a.engine, &st).await;
    }
    assert_eq!(
        read(&w)
            .await
            .expect("a stranger's row does not make the list wait"),
        before,
        "the list reads as without the row"
    );
}

/// A removed device signs an add that cites a row nobody holds: the list is
/// read, without that device and without the add.
async fn a_removed_devices_row(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let ev = evict(&w, &yes_id, &w.prop, &[]).await;
    land(&w, &ev).await;
    let d4 = person(dsn).await;
    put(&w.a.engine, &d4_record(&w, &d4).await, "D4's record").await;
    let pen = Pen {
        kid: w.d2.pen.kid,
        iss: w.a.pen.iss.clone(),
    };
    let st = add_citing(&w, &d4, &pen, &w.d2, 4_000).await;
    let _ = door(&w.a.engine, &st).await;
    assert_eq!(
        read(&w).await.expect("the list reads"),
        keys(&[&w.a, &w.b]),
        "the removed device's row does not hold up the list"
    );
}

/// The person's own add cites the new key's record, not yet held: the list
/// answers without the device, the add is reported with the record it lacks;
/// once the record is held the device is on the list.
async fn the_persons_own_add_waits_for_its_record(dsn: &str) {
    use ciris_persist::ask::produce::{further_voice, occurrence, Occurrence};
    let (w, yes) = three_devices(dsn).await;
    let d4 = person(dsn).await;
    let rec = d4_record(&w, &d4).await;
    let rec_id = RowId::of_statement(&rec).unwrap();
    let at = u64::try_from(now_ms()).unwrap() + 2_000;
    let add = sign(
        &w.a,
        &occurrence(
            &w.a.pen,
            &Occurrence {
                cites: &[rec_id.0, yes.0],
                ..add_at(&w.a, &w.prop, &d4, at)
            },
        )
        .unwrap(),
    )
    .await;
    let add_id = put(&w.a.engine, &add, "the person's own add").await;
    let got = read_with_left_out(&w).await;
    assert_eq!(got.keys, keys(&[&w.a, &w.b, &w.d2]), "the list answers");
    assert!(
        got.left_out
            .iter()
            .any(|l| l.row == add_id && l.lacks.contains(&rec_id)),
        "the add is reported with the record it lacks: {:?}",
        got.left_out
    );
    put(&w.a.engine, &rec, "the record arrives").await;
    let cosign = sign(&d4, &further_voice(&add, &d4.pen).unwrap()).await;
    put(&w.a.engine, &cosign, "D4 cosigns").await;
    let yes = w.vote(&w.b, VoteState::Assent, &add_id).await;
    put(&w.a.engine, &yes, "D1 assents").await;
    let got = read_with_left_out(&w).await;
    assert_eq!(
        got.keys,
        keys(&[&w.a, &w.b, &w.d2, &d4]),
        "the device is on the list"
    );
    assert!(got.left_out.is_empty(), "{:?}", got.left_out);
}

both!(
    sqlite_a_strangers_row_does_not_make_the_list_wait,
    postgres_a_strangers_row_does_not_make_the_list_wait,
    a_strangers_row
);
both!(
    sqlite_a_removed_devices_row_does_not_make_the_list_wait,
    postgres_a_removed_devices_row_does_not_make_the_list_wait,
    a_removed_devices_row
);
both!(
    sqlite_the_persons_own_add_waits_for_the_record_it_cites,
    postgres_the_persons_own_add_waits_for_the_record_it_cites,
    the_persons_own_add_waits_for_its_record
);

async fn before_add_cite(dsn: &str) {
    lost_device_before_removal(dsn, Bad::AddCite).await;
}
async fn before_stranger_cite(dsn: &str) {
    lost_device_before_removal(dsn, Bad::StrangerCite).await;
}
both!(
    sqlite_a_lost_devices_add_with_an_invented_key_record_does_not_block_its_removal,
    postgres_a_lost_devices_add_with_an_invented_key_record_does_not_block_its_removal,
    before_add_cite
);
both!(
    sqlite_a_strangers_add_with_an_invented_key_record_does_not_block_a_removal,
    postgres_a_strangers_add_with_an_invented_key_record_does_not_block_a_removal,
    before_stranger_cite
);

async fn before_key_end_of_a(dsn: &str) {
    lost_device_before_removal(dsn, Bad::KeyEndOfA).await;
}
both!(
    sqlite_a_lost_device_that_ends_another_key_with_an_invented_reference_does_not_block_its_removal,
    postgres_a_lost_device_that_ends_another_key_with_an_invented_reference_does_not_block_its_removal,
    before_key_end_of_a
);
