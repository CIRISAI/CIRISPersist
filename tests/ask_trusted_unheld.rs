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

use ciris_persist::ask::moderation::VoteState;
use ciris_persist::ask::produce::{
    device_grant, evict_device, BindingScope, DeviceGrant, Eviction, GrantPlacement, Pen,
};
use ciris_persist::ask::seats::{person_keys, AskError};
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
                further_heads: &[],
                cites: &[RowId::of_statement(&w.a.record).unwrap().0, yes_id.0],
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

/// An unheld HEAD still waits.
async fn unheld_head(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let (_, missing) = grant_of_d2(&w, None, 3_000).await;
    let ev = evict(&w, &yes_id, &missing, &[]).await;
    land(&w, &ev).await;
    let got = read(&w).await;
    assert!(
        matches!(got, Err(AskError::Waiting { .. })),
        "an unheld head waits: {got:?}"
    );
}

/// An id named under `trusted_through` AND under another role still waits.
async fn trusted_and_cited(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let (_, missing) = grant_of_d2(&w, None, 3_000).await;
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
    let got = read(&w).await;
    assert!(
        matches!(got, Err(AskError::Waiting { .. })),
        "an id named by a cite too still waits: {got:?}"
    );
}

/// An id the removal trusts and another row of the person's names as its head
/// still waits.
async fn trusted_and_named_by_another_row(dsn: &str) {
    let (w, yes_id) = three_devices(dsn).await;
    let missing_st = w.vote(&w.d2, VoteState::Assent, &w.prop).await;
    let missing = RowId::of_statement(&missing_st).unwrap();
    // D2's answer to the missing row: it names the missing row as the one it answers.
    let answer = w.vote(&w.d2, VoteState::Assent, &missing).await;
    put(&w.a.engine, &answer, "D2's answer naming the missing row").await;
    let ev = evict(&w, &yes_id, &w.prop, &[missing.0]).await;
    land(&w, &ev).await;
    let got = read(&w).await;
    assert!(
        matches!(got, Err(AskError::Waiting { .. })),
        "an id another row names still waits: {got:?}"
    );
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
    sqlite_an_id_a_removal_trusts_and_another_row_names_still_waits,
    postgres_an_id_a_removal_trusts_and_another_row_names_still_waits,
    trusted_and_named_by_another_row
);
both!(
    sqlite_the_list_the_row_and_the_conclusion_agree_on_a_removal_with_an_unheld_trusted_row,
    postgres_the_list_the_row_and_the_conclusion_agree_on_a_removal_with_an_unheld_trusted_row,
    three_readings_agree
);
both!(
    sqlite_an_unheld_head_still_waits,
    postgres_an_unheld_head_still_waits,
    unheld_head
);
both!(
    sqlite_an_id_named_by_a_cite_too_still_waits,
    postgres_an_id_named_by_a_cite_too_still_waits,
    trusted_and_cited
);
