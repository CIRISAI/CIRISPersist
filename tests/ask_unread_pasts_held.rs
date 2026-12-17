//! A row whose past is not all held, and a row the crate cannot present, are
//! read by one rule (`ask::seats`): a row waits for what it names only where
//! a key that signed it stands in a roster the reading reads or a held end of
//! its key names it; a row of any other key is read as a row of no kind and
//! the rows that name it stay in. Every row is made by a producer, signed by
//! a person's own key and put through the statement door; where no producer
//! states a shape, the producer's draft is edited and signed with the same
//! helper.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::{objection_raised, VoteState};
use ciris_persist::ask::produce::{evict_device, revoke_key, GrantPlacement, KeyRevocation};
use ciris_persist::federation::edition2::emit::family_of_dimension;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use uw::*;

/// X's `objection:raised` naming `answers`, citing the room's head.
async fn x_objection(w: &World, answers: &[u8; 32]) -> Vec<u8> {
    let d = objection_raised(&w.x.pen, &w.act(T0), answers, None).unwrap();
    let d = redraft(
        &w.x.pen,
        &d,
        &w.x.pen.iss,
        "scores",
        &family_of_dimension("objection:raised:v1").unwrap(),
        |m| with_also_cites(m, &[w.head.0]),
    );
    sign(&w.x, &d).await
}

async fn pending_door_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let st = x_objection(&w, &NOBODY).await;
    let out = door(w.engine(), &st).await;
    assert!(
        matches!(out, Ok(StatementOutcome::Pending { new: true, .. })),
        "step 1: the door keeps a row naming an unheld id as pending: {out:?}"
    );
    assert_eq!(
        w.both().await,
        before,
        "a row the door keeps as pending, naming an unheld id and a room row, is no part of the reading"
    );
}

/// The id X's row answers lands later: the room reads before and after.
async fn pending_row_then_the_row_lands_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let missing = sign(
        &w.rb,
        &objection_raised(&w.rb.pen, &w.act(T0), &w.head.0, None).unwrap(),
    )
    .await;
    let missing_id = RowId::of_statement(&missing).unwrap();
    let st = x_objection(&w, &missing_id.0).await;
    w.put(&st, "step 1: X's row naming a row not yet held")
        .await;
    assert_eq!(
        w.both().await,
        before,
        "the room reads while the named row is missing"
    );
    w.put(&missing, "step 2: the missing row lands").await;
    assert_eq!(
        w.both().await,
        before,
        "the room reads as before once the named row has landed"
    );
}

/// As above with X's own record landing last.
async fn pending_row_record_last_body(dsn: &str) {
    let w = world_with(dsn, false).await;
    let before = w.both().await;
    let missing = sign(
        &w.rb,
        &objection_raised(&w.rb.pen, &w.act(T0), &w.head.0, None).unwrap(),
    )
    .await;
    let missing_id = RowId::of_statement(&missing).unwrap();
    let st = x_objection(&w, &missing_id.0).await;
    w.put(&st, "step 1: X's row before X's record").await;
    assert_eq!(w.both().await, before, "step 2: the room reads");
    w.put(&w.x.record, "step 3: X's own record lands").await;
    assert_proven(w.engine(), &w.x.record, "step 4: X's own record").await;
    assert_eq!(
        w.both().await,
        before,
        "step 5: the room reads with X's row proven and its name missing"
    );
    w.put(&missing, "step 6: the missing row lands").await;
    assert_eq!(
        w.both().await,
        before,
        "the room reads as before once the named row has landed"
    );
}

/// A member's eviction by count that holds X's unpresentable row in its past
/// still lands.
async fn eviction_over_an_unpresentable_row_body(dsn: &str) {
    let w = world(dsn).await;
    let p = &w.p;
    let yes = p.vote(&p.b, VoteState::Assent, &p.prop).await;
    let yes_id = put(&p.a.engine, &yes, "step 1: D1 seats D2").await;
    let seated = w.keys().await.expect("step 2: the person reads");
    assert!(seated.contains(&p.d2.pen.iss), "D2 is seated");
    let row = two_scope_delegation(&w, &w.x).await;
    let row_id = w.put(&row, "step 3: X's row of two scopes").await;
    let at = u64::try_from(now_ms()).unwrap() + 5_000;
    let evict = sign(
        &p.a,
        &evict_device(
            &p.a.pen,
            &ciris_persist::ask::produce::Eviction {
                placement: GrantPlacement::SelfScope,
                identity_key_id: &p.a.pen.iss,
                occurrence_key_id: &p.d2.pen.iss,
                author: None,
                for_key_id: None,
                revoked_at_ms: at,
                effective_at_ms: at,
                head: &p.prop.0,
                further_heads: &[],
                cites: &[
                    RowId::of_statement(&p.a.record).unwrap().0,
                    yes_id.0,
                    row_id.0,
                ],
                trusted_through: &[],
                asserted_at_ms: at,
            },
        )
        .unwrap(),
    )
    .await;
    let ev = put(&p.a.engine, &evict, "step 4: P's eviction naming X's row").await;
    let assent = p.vote(&p.b, VoteState::Assent, &ev).await;
    put(&p.a.engine, &assent, "step 5: D1's assent").await;
    let mut want = seated;
    want.remove(&p.d2.pen.iss);
    assert_eq!(
        w.keys().await.expect("the person reads"),
        want,
        "an eviction by count lands though a row of an outside key that cannot be presented is in its past"
    );
}

/// A row of two scopes signed by X, and X's own end naming it: the reading
/// stays undecided.
async fn end_names_an_unpresentable_row_body(dsn: &str) {
    let w = world(dsn).await;
    let row = two_scope_delegation(&w, &w.x).await;
    let row_id = w.put(&row, "step 1: X's row of two scopes").await;
    assert_proven(w.engine(), &row, "X's row of two scopes").await;
    w.both().await;
    let rev = sign(
        &w.x,
        &revoke_key(
            &w.x.pen,
            &KeyRevocation {
                revoked_key: &w.x.pen.iss,
                revoked_after_ms: Some(T0),
                placement: GrantPlacement::Federation,
                cites: &[],
                trusted_through: &[row_id.0],
                asserted_at_ms: T0 + 1_000,
            },
        )
        .unwrap(),
    )
    .await;
    w.put(&rev, "step 2: X's end naming the row").await;
    let room = w.room().await;
    assert!(
        stops_on_a_row(&room),
        "a row an end of its signer names under trusted_through keeps the reading undecided: {room:?}"
    );
}

both!(
    sqlite_a_row_the_door_keeps_pending_naming_an_unheld_id_is_no_part_of_the_reading,
    postgres_a_row_the_door_keeps_pending_naming_an_unheld_id_is_no_part_of_the_reading,
    pending_door_body
);
both!(
    sqlite_the_room_reads_before_and_after_the_row_a_pending_row_names_lands,
    postgres_the_room_reads_before_and_after_the_row_a_pending_row_names_lands,
    pending_row_then_the_row_lands_body
);
both!(
    sqlite_the_room_reads_as_before_when_the_signers_record_and_then_the_named_row_land_last,
    postgres_the_room_reads_as_before_when_the_signers_record_and_then_the_named_row_land_last,
    pending_row_record_last_body
);
both!(
    sqlite_an_eviction_by_count_lands_over_a_row_that_cannot_be_presented,
    postgres_an_eviction_by_count_lands_over_a_row_that_cannot_be_presented,
    eviction_over_an_unpresentable_row_body
);
both!(
    sqlite_a_row_an_end_of_its_signer_names_keeps_the_reading_undecided,
    postgres_a_row_an_end_of_its_signer_names_keeps_the_reading_undecided,
    end_names_an_unpresentable_row_body
);
