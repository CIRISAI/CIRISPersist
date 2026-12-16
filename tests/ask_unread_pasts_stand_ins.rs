//! A held row the crate cannot present as it stands is read as a row of no
//! kind, with its names kept, unless a key that signed it stands in a roster
//! the reading reads (`ask::seats`). Every row is made by a producer, signed
//! by a person's own key and put through the statement door; where no
//! producer states a shape (a row with no head, a key record naming a row,
//! a receipt over several acts), the nearest producer's draft is edited and
//! signed with the same helper.
//!
//! Postgres runs when `CIRIS_PERSIST_TEST_PG_URL` is set; the people are
//! fresh random keys each run.

#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::produce::{
    claim_withdraw, evict_device, key_record, occurrence, Eviction, GrantPlacement, KeyRecord,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::edition2::row_ref;
use uw::*;

/// X's occurrence naming `dev`'s key with no head, signed by `who`.
async fn headless_occurrence(w: &World, who: &Person, dev: &Person) -> Vec<u8> {
    let head = RowId::of_statement(&who.record).unwrap();
    let d = occurrence(&who.pen, &add_at(who, &head, dev, 2_000)).unwrap();
    let d = redraft(
        &who.pen,
        &d,
        &dev.pen.iss,
        "scores",
        ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        |m| without_ref(m, "head"),
    );
    let _ = w;
    sign(who, &d).await
}

/// Put `st` and require the readings to answer as they did.
async fn reads_as_before(w: &World, st: &[u8], step: &str, what: &str) {
    let before = w.both().await;
    w.put(st, step).await;
    assert_eq!(w.both().await, before, "{what}");
}

async fn headless_occurrence_body(dsn: &str) {
    let w = world(dsn).await;
    let st = headless_occurrence(&w, &w.x, &w.p.a).await;
    reads_as_before(
        &w,
        &st,
        "step 1: X's occurrence naming P's key, no head",
        "an occurrence naming no head is a row of no kind",
    )
    .await;
}

async fn headless_revocation_body(dsn: &str) {
    let w = world(dsn).await;
    let head = RowId::of_statement(&w.x.record).unwrap();
    let d = evict_device(
        &w.x.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.p.a.pen.iss,
            occurrence_key_id: &w.p.a.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: 3_000,
            effective_at_ms: 3_000,
            head: &head.0,
            further_heads: &[],
            cites: &[head.0],
            trusted_through: &[],
            asserted_at_ms: 3_000,
        },
    )
    .unwrap();
    let d = redraft(
        &w.x.pen,
        &d,
        &w.p.a.pen.iss,
        "scores",
        &ciris_verify_core::namespace_match::family_id("identity:occurrence_revocation"),
        |m| without_ref(m, "head"),
    );
    let st = sign(&w.x, &d).await;
    reads_as_before(
        &w,
        &st,
        "step 1: X's revocation about P, no head",
        "an occurrence revocation naming no head is a row of no kind",
    )
    .await;
}

async fn two_scope_delegation_body(dsn: &str) {
    let w = world(dsn).await;
    let st = two_scope_delegation(&w, &w.x).await;
    assert_proven(w.engine(), &st, "X's delegation of two scopes").await;
    reads_as_before(
        &w,
        &st,
        "step 1: X's delegation of two scopes naming the room",
        "a delegation of two scopes by a key outside the roster is a row of no kind",
    )
    .await;
}

async fn ack_over_two_acts_body(dsn: &str) {
    let w = world(dsn).await;
    let acts = [w.head.0, w.p.d1_add.0];
    let st = ack_over(&w, &w.x, &acts).await;
    reads_as_before(
        &w,
        &st,
        "step 1: X's receipt over two acts",
        "a receipt over two acts by a key outside the roster is a row of no kind",
    )
    .await;
}

async fn member_ack_over_two_acts_body(dsn: &str) {
    let w = world(dsn).await;
    assert_eq!(w.room().await.expect("step 1: the room reads").len(), 3);
    let st = ack_over(&w, &w.rb, &[w.head.0, w.p.d1_add.0]).await;
    w.put(&st, "step 2: a member's receipt over two acts").await;
    let room = w.room().await;
    assert!(
        stops_on_a_row(&room),
        "a receipt over two acts by a seated key keeps the reading undecided: {room:?}"
    );
}

async fn key_record_naming_a_room_row_body(dsn: &str) {
    let w = world(dsn).await;
    let d = key_record(&KeyRecord {
        key: &w.x.key,
        identity_types: &["user"],
        asserted_at_ms: 2_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: None,
    })
    .unwrap();
    let d = redraft(
        &w.x.pen,
        &d,
        &w.x.pen.iss,
        "scores",
        ciris_persist::federation::edition2::emit::KEY_RECORD_FAMILY,
        |m| with_ref(m, "target", row_ref(&w.head.0)),
    );
    let st = sign(&w.x, &d).await;
    reads_as_before(
        &w,
        &st,
        "step 1: X's key record naming a room row",
        "a key record whose target is no key record is a row of no kind",
    )
    .await;
}

async fn withdrawal_of_a_window_row_body(dsn: &str) {
    let w = world(dsn).await;
    let before = w.both().await;
    let held = sign(&w.x, &held_naming(&w, &w.x, &NOBODY)).await;
    w.put(&held, "step 1: X's window row naming an unheld row")
        .await;
    assert_eq!(w.both().await, before, "step 2: the window row alone");
    let wd = sign(
        &w.x,
        &claim_withdraw(&w.x.pen, &held, None, T0 + 1).unwrap(),
    )
    .await;
    w.put(&wd, "step 3: X's withdrawal of its own window row")
        .await;
    assert_eq!(
        w.both().await,
        before,
        "a withdrawal of a window row by its signer, beside the row, is no part of the reading"
    );
}

async fn member_two_scope_delegation_body(dsn: &str) {
    let w = world(dsn).await;
    assert_eq!(w.room().await.expect("step 1: the room reads").len(), 3);
    let st = two_scope_delegation(&w, &w.rb).await;
    w.put(&st, "step 2: a member's delegation of two scopes")
        .await;
    let room = w.room().await;
    assert!(
        stops_on_a_row(&room),
        "a delegation of two scopes by a seated key keeps the reading undecided: {room:?}"
    );
}

async fn member_headless_occurrence_body(dsn: &str) {
    let w = world(dsn).await;
    let st = headless_occurrence(&w, &w.rb, &w.p.a).await;
    reads_as_before(
        &w,
        &st,
        "step 1: a member's occurrence naming P's key, no head",
        "an occurrence naming no head stops no reading whoever signed it",
    )
    .await;
}

async fn eviction_of_a_never_seated_key_body(dsn: &str) {
    let w = world(dsn).await;
    let head = RowId::of_statement(&w.x.record).unwrap();
    let d = evict_device(
        &w.x.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.x.pen.iss,
            occurrence_key_id: &w.p.a.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: T0,
            effective_at_ms: T0,
            head: &head.0,
            further_heads: &[],
            cites: &[head.0],
            trusted_through: &[],
            asserted_at_ms: T0,
        },
    )
    .unwrap();
    let before = w.both().await;
    let ev = sign(&w.x, &d).await;
    let ev_id = w.put(&ev, "step 1: X's eviction of P's key").await;
    let (held, landed) = held_and_landed(&w.x, &ev_id, T0).await;
    w.put(&held, "step 2: X's window opener").await;
    w.put(&landed, "step 3: X's landing, 25 hours on").await;
    assert_eq!(
        w.both().await,
        before,
        "an eviction of a key from a roster that never seated it, with its window rows, is no part of the reading"
    );
}

both!(
    sqlite_an_occurrence_naming_no_head_is_a_row_of_no_kind,
    postgres_an_occurrence_naming_no_head_is_a_row_of_no_kind,
    headless_occurrence_body
);
both!(
    sqlite_an_occurrence_revocation_naming_no_head_is_a_row_of_no_kind,
    postgres_an_occurrence_revocation_naming_no_head_is_a_row_of_no_kind,
    headless_revocation_body
);
both!(
    sqlite_a_delegation_of_two_scopes_by_a_key_outside_the_roster_is_a_row_of_no_kind,
    postgres_a_delegation_of_two_scopes_by_a_key_outside_the_roster_is_a_row_of_no_kind,
    two_scope_delegation_body
);
both!(
    sqlite_a_receipt_over_two_acts_by_a_key_outside_the_roster_is_a_row_of_no_kind,
    postgres_a_receipt_over_two_acts_by_a_key_outside_the_roster_is_a_row_of_no_kind,
    ack_over_two_acts_body
);
both!(
    sqlite_a_receipt_over_two_acts_by_a_seated_key_keeps_the_reading_undecided,
    postgres_a_receipt_over_two_acts_by_a_seated_key_keeps_the_reading_undecided,
    member_ack_over_two_acts_body
);
both!(
    sqlite_a_key_record_whose_target_is_no_key_record_is_a_row_of_no_kind,
    postgres_a_key_record_whose_target_is_no_key_record_is_a_row_of_no_kind,
    key_record_naming_a_room_row_body
);
both!(
    sqlite_a_withdrawal_of_a_window_row_beside_the_row_is_no_part_of_the_reading,
    postgres_a_withdrawal_of_a_window_row_beside_the_row_is_no_part_of_the_reading,
    withdrawal_of_a_window_row_body
);
both!(
    sqlite_a_delegation_of_two_scopes_by_a_seated_key_keeps_the_reading_undecided,
    postgres_a_delegation_of_two_scopes_by_a_seated_key_keeps_the_reading_undecided,
    member_two_scope_delegation_body
);
both!(
    sqlite_an_occurrence_naming_no_head_stops_no_reading_whoever_signed_it,
    postgres_an_occurrence_naming_no_head_stops_no_reading_whoever_signed_it,
    member_headless_occurrence_body
);
both!(
    sqlite_an_eviction_of_a_key_from_a_roster_that_never_seated_it_is_no_part_of_the_reading,
    postgres_an_eviction_of_a_key_from_a_roster_that_never_seated_it_is_no_part_of_the_reading,
    eviction_of_a_never_seated_key_body
);
