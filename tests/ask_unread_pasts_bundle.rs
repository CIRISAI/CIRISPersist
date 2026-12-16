//! A row of a key that stands in no roster the reading reads leaves the
//! genesis seats and the rooms as they read (`ask::seats`): the seats a
//! genesis bundle names read at the anchor, and a row that names the held
//! bundle and a room row alters neither. Every row is made by a producer,
//! signed by a person's own key and put through the statement door.
//!
//! Needs the `test-anchor` feature. Postgres runs when
//! `CIRIS_PERSIST_TEST_PG_URL` is set; the people are fresh random keys each
//! run.
#![cfg(all(feature = "test-anchor", feature = "sqlite"))]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::produce::{accept_root_citing, occurrence, BindingScope};
use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, FAMILY_KEY_ID};
use ciris_persist::federation::edition2::genesis::{is_canonical_by_bundle, put_genesis_bundle};
use ciris_persist::federation::edition2::names::RowId;
use uw::*;

fn mock_root() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
}

/// The first bundle, imported through the door with no anchor supplied.
async fn import_bundle(w: &World) {
    mock_root();
    let c = bundle_v2();
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    let dir = w.engine().federation_directory();
    put_genesis_bundle(dir.as_ref(), &statements, None)
        .await
        .expect("step 1: the door takes the bundle");
    for seat in &c.seats {
        w.put(&seat.record.statement, "step 2: a seat's key record")
            .await;
    }
}

async fn canonical(w: &World, seat: &str) -> bool {
    let dir = w.engine().federation_directory();
    is_canonical_by_bundle(dir.as_ref(), seat)
        .await
        .expect("the seat reads")
}

/// X's row naming the held bundle and a room row: the room, the person and the
/// seats read as before.
async fn names_bundle_and_room_row_body(dsn: &str) {
    let w = world(dsn).await;
    import_bundle(&w).await;
    let seat = bundle_v2().serve_node_identity_ref(0).to_owned();
    assert!(canonical(&w, &seat).await, "step 3: the seat reads");
    let before = w.both().await;
    let d = accept_root_citing(
        &w.x.pen,
        FAMILY_KEY_ID,
        Some(&bundle_v2().object_id),
        &[],
        T0,
        &BindingScope::SelfScope,
        &[w.head.0],
    )
    .expect("step 4: the edge drafts");
    let st = sign(&w.x, &d).await;
    w.put(&st, "step 5: X's edge naming the bundle and a room row")
        .await;
    assert_eq!(
        w.both().await,
        before,
        "a row naming a held genesis bundle and a room row is no part of the reading"
    );
    assert!(canonical(&w, &seat).await, "the seat still reads");
}

/// The bundle's seat reads, and X's occurrence of that seat's key with no head
/// alters nothing.
async fn seat_reads_without_a_head_body(dsn: &str) {
    let w = world(dsn).await;
    import_bundle(&w).await;
    let seat = bundle_v2().serve_node_identity_ref(0).to_owned();
    assert!(
        canonical(&w, &seat).await,
        "step 3: the bundle's seat reads"
    );
    let before = w.both().await;
    let head = RowId::of_statement(&w.x.record).unwrap();
    let mut o = add_at(&w.x, &head, &w.p.b, 2_000);
    o.occurrence_key_id = &seat;
    let d = occurrence(&w.x.pen, &o).expect("step 4: the occurrence drafts");
    let d = redraft(
        &w.x.pen,
        &d,
        &seat,
        "scores",
        ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        |m| without_ref(m, "head"),
    );
    let st = sign(&w.x, &d).await;
    w.put(&st, "step 5: X's occurrence of the seat's key, no head")
        .await;
    assert!(
        canonical(&w, &seat).await,
        "the bundle's seat reads with a row naming its key and no head held"
    );
    assert_eq!(
        w.both().await,
        before,
        "the room and the person read as before"
    );
}

both!(
    sqlite_a_row_naming_a_held_bundle_and_a_room_row_is_no_part_of_the_reading,
    postgres_a_row_naming_a_held_bundle_and_a_room_row_is_no_part_of_the_reading,
    names_bundle_and_room_row_body
);
both!(
    sqlite_a_bundles_seat_reads_beside_an_occurrence_of_its_key_with_no_head,
    postgres_a_bundles_seat_reads_beside_an_occurrence_of_its_key_with_no_head,
    seat_reads_without_a_head_body
);
