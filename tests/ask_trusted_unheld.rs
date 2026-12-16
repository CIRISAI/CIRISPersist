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

// ---- today ---------------------------------------------------------------------

/// Fails on purpose so what happens today shows in CI (`-f expect=fail`).
#[test]
fn zz_today() {
    std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let mut out = String::new();
                    {
                        let (w, yes_id) = three_devices("sqlite::memory:").await;
                        let held = RowId::of_statement(&w.d2_record).unwrap();
                        let missing_st = w.vote(&w.d2, VoteState::Assent, &w.prop).await;
                        let missing = RowId::of_statement(&missing_st).unwrap();
                        let ev = evict(&w, &yes_id, &w.prop, &[held.0, missing.0]).await;
                        land(&w, &ev).await;
                        out.push_str(&format!(
                            "held = {held:?}, missing = {missing:?}, eviction = {ev:?}, yes = {yes_id:?}, prop = {:?}\n",
                            w.prop
                        ));
                        out.push_str(&format!("unheld trusted row: {:?}\n", read(&w).await));
                        put(&w.a.engine, &missing_st, "arrives").await;
                        out.push_str(&format!("  after it arrives: {:?}\n", read(&w).await));
                    }
                    {
                        let (w, yes_id) = three_devices("sqlite::memory:").await;
                        let (_, gone) = grant_of_d2(&w, None, 3_000).await;
                        let st = w.vote(&w.d2, VoteState::Assent, &gone).await;
                        let row = put(&w.a.engine, &st, "row").await;
                        let ev = evict(&w, &yes_id, &w.prop, &[row.0]).await;
                        land(&w, &ev).await;
                        out.push_str(&format!(
                            "gone = {gone:?}, row = {row:?}, eviction = {ev:?}\nheld trusted row, its past not held: {:?}\n",
                            read(&w).await
                        ));
                    }
                    {
                        let (w, yes_id) = three_devices("sqlite::memory:").await;
                        let (_, missing) = grant_of_d2(&w, None, 3_000).await;
                        let ev = evict(&w, &yes_id, &missing, &[]).await;
                        land(&w, &ev).await;
                        out.push_str(&format!("unheld head: {:?}\n", read(&w).await));
                    }
                    panic!("{out}");
                });
        })
        .unwrap()
        .join()
        .unwrap();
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
    sqlite_an_unheld_head_still_waits,
    postgres_an_unheld_head_still_waits,
    unheld_head
);
both!(
    sqlite_an_id_named_by_a_cite_too_still_waits,
    postgres_an_id_named_by_a_cite_too_still_waits,
    trusted_and_cited
);
