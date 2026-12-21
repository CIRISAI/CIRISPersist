//! v62.10.1 — a second bundle of the lineage that adds one serve seat, imported
//! with no reader supplied, held, counted and extending the node's line, is in
//! force with no acceptance (CC 3.2 T6, Kernel 0.8.0): every seat it names is
//! canonical, and nothing is undecided. Accepting it changes nothing that is
//! read; a seat it drops or re-seats reads as it says from the moment it is
//! held. A second bundle carrying one holder
//! voice is held and in force for no reader.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{accept_root, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, later_v2, reseat_xwing_v2, TestCeremonyV2, FAMILY_KEY_ID,
};
use ciris_persist::federation::edition2::genesis::{
    is_canonical_by_bundle, is_canonical_by_bundle_for, put_genesis_bundle,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "seat-add-reader").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("seat-add-reader-{seed}"),
        Some(Arc::new(mldsa)),
        Some("seat-add-reader".into()),
    ))
}

/// Import `c` through the door with no anchor supplied.
async fn import(engine: &Engine, c: &TestCeremonyV2) {
    let dir = engine.federation_directory();
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    put_genesis_bundle(dir.as_ref(), &statements, None)
        .await
        .expect("the door takes the bundle");
}

async fn listed(engine: &Engine) -> Vec<String> {
    engine
        .list_canonical_servers()
        .await
        .expect("list_canonical_servers")
        .into_iter()
        .map(|r| r.key_id)
        .collect()
}

/// The admission-side canonical read (`federation::is_canonical`: the accord
/// roster, then the bundle's seat), which reads at the anchor.
async fn gate(engine: &Engine, key_id: &str) -> bool {
    let dir = engine.federation_directory();
    ciris_persist::federation::is_canonical(&*dir, key_id)
        .await
        .expect("the gate reads with no error")
}

/// The fixture genesis's custody evidence chains to the MOCK attestation root.
fn mock_root() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
}

async fn world(dsn: &str) {
    mock_root();
    let v1 = bundle_v2();
    let old_a = v1.serve_node_identity_ref(0).to_owned();
    let old_b = v1.serve_node_identity_ref(1).to_owned();

    // ---- 1, 2, 3: v2 with two of three holder voices adds one seat.
    let node = Engine::with_signer_test_genesis(signer(0xD1), dsn)
        .await
        .expect("engine");
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let new = v2.serve_node_identity_ref(2).to_owned();
    import(&node, &v2).await;
    // The seats' own key records, held by the statement door, so each seat
    // has a `federation_keys` row for `list_canonical_servers` to read.
    for seat in &v2.seats {
        node.put_edition2_statement(&seat.record.statement, None)
            .await
            .expect("the seat's key record");
    }
    let dir = node.federation_directory();

    // Before any acceptance: the second bundle is in force, the added seat too.
    assert!(is_canonical_by_bundle(dir.as_ref(), &old_a).await.unwrap());
    assert!(is_canonical_by_bundle(dir.as_ref(), &old_b).await.unwrap());
    assert!(is_canonical_by_bundle(dir.as_ref(), &new).await.unwrap());
    let reader = node.node_root_reader().await.expect("reader");
    assert!(reader.is_none(), "the node acknowledged nothing");
    for (k, want) in [(&old_a, true), (&new, true)] {
        assert_eq!(
            is_canonical_by_bundle_for(dir.as_ref(), reader.as_ref(), k)
                .await
                .unwrap(),
            want,
            "node reader, before acceptance: {k}"
        );
        assert_eq!(gate(&node, k).await, want, "the admission gate: {k}");
    }
    assert!(node.is_canonical(&old_a).await.unwrap());
    assert!(node.is_canonical(&new).await.unwrap());
    let seats: Vec<String> = node
        .seats_in_force_for_node()
        .await
        .expect("seats")
        .into_iter()
        .map(|s| s.identity_ref)
        .collect();
    assert!(seats.contains(&old_a) && seats.contains(&old_b) && seats.contains(&new));
    let before = listed(&node).await;
    assert!(before.contains(&old_a) && before.contains(&old_b));
    assert!(before.contains(&new));

    accept(&node, 0xD1, &v2).await;
    // The edge is held: the node's own reader carries it as an acknowledgement.
    let reader = node.node_root_reader().await.expect("reader");
    assert_eq!(
        reader.as_ref().map(|r| r.acks.clone()),
        Some(vec![RowId(v2.object_id)])
    );
    for k in [&old_a, &old_b, &new] {
        assert!(
            is_canonical_by_bundle_for(dir.as_ref(), reader.as_ref(), k)
                .await
                .unwrap(),
            "node reader, after acceptance: {k}"
        );
        assert!(
            node.is_canonical(k).await.unwrap(),
            "Engine::is_canonical {k}"
        );
        assert!(
            gate(&node, k).await,
            "the admission gate, after acceptance: {k}"
        );
    }
    let after = listed(&node).await;
    assert!(after.contains(&old_a) && after.contains(&old_b) && after.contains(&new));
    let seats: Vec<String> = node
        .seats_in_force_for_node()
        .await
        .expect("seats")
        .into_iter()
        .map(|s| s.identity_ref)
        .collect();
    assert!(seats.contains(&old_a) && seats.contains(&old_b) && seats.contains(&new));
}

/// The node accepts `v2`: its own key record (dated before the acceptance) is
/// held, then its `trust:accepts:v1` edge naming `v2`, through the producer.
async fn accept(node: &Engine, seed: u8, v2: &TestCeremonyV2) {
    let key = composite_public_key(&signer(seed)).await.expect("node key");
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 600_000;
    let rec = key_record_draft(&key, &["node"], at, None, None).expect("record draft");
    let rec = node.sign_draft(&rec).await.expect("sign record");
    node.put_edition2_statement(&rec, None)
        .await
        .expect("the node's key record");
    let (kid, iss) = signer_identity(&signer(seed)).await.expect("identity");
    let draft = accept_root(
        &Pen { kid, iss },
        FAMILY_KEY_ID,
        Some(&v2.object_id),
        &[],
        at + 300_000,
        &BindingScope::SelfScope,
    )
    .expect("acceptance draft");
    let edge = node.sign_draft(&draft).await.expect("sign acceptance");
    node.put_edition2_statement(&edge, None)
        .await
        .expect("the acceptance is held");
}

/// A node holding the fixture genesis and `v2` (its seats' key records held).
async fn node_with(dsn: &str, seed: u8, v2: &TestCeremonyV2) -> Engine {
    mock_root();
    let node = Engine::with_signer_test_genesis(signer(seed), dsn)
        .await
        .expect("engine");
    import(&node, v2).await;
    for seat in bundle_v2().seats.iter().chain(v2.seats.iter()) {
        node.put_edition2_statement(&seat.record.statement, None)
            .await
            .expect("the seat's key record");
    }
    node
}

/// A v2 that drops seat 12: once v2 is held and counted the dropped seat is
/// canonical neither at the gate nor for the Engine, before acceptance and
/// after it.
async fn drop_world(dsn: &str) {
    let v1 = bundle_v2();
    let (keep, dropped) = (
        v1.serve_node_identity_ref(0).to_owned(),
        v1.serve_node_identity_ref(1).to_owned(),
    );
    let v2 = later_v2(v1, &[1, 2, 3], &[11], &[1, 2]);
    let node = node_with(dsn, 0xD3, &v2).await;
    assert!(gate(&node, &keep).await && node.is_canonical(&keep).await.unwrap());
    assert!(
        !gate(&node, &dropped).await,
        "gate, before acceptance: dropped"
    );
    assert!(!node.is_canonical(&dropped).await.unwrap());
    let before = listed(&node).await;
    assert!(before.contains(&keep) && !before.contains(&dropped));
    accept(&node, 0xD3, &v2).await;
    assert!(gate(&node, &keep).await && node.is_canonical(&keep).await.unwrap());
    assert!(!gate(&node, &dropped).await, "gate: the dropped seat");
    assert!(!node.is_canonical(&dropped).await.unwrap());
    let after = listed(&node).await;
    assert!(after.contains(&keep) && !after.contains(&dropped));
}

/// A v2 that re-seats seat 11 (a new binding): the seat in force for the node
/// is v2's placement as soon as v2 is held and counted, and stays so after
/// acceptance.
async fn reseat_world(dsn: &str) {
    let v1 = bundle_v2();
    let v2 = reseat_xwing_v2(v1, 11, 1, &[1, 2]);
    let seat = v1.serve_node_identity_ref(0).to_owned();
    let node = node_with(dsn, 0xD4, &v2).await;
    let binding_of = |seats: Vec<ciris_persist::federation::edition2::genesis::PlacedSeat>| {
        seats
            .into_iter()
            .find(|s| s.identity_ref == seat)
            .map(|s| (s.binding, s.transit_xwing_pubkey, s.dial_hints))
            .expect("the seat is in force")
    };
    let before = binding_of(node.seats_in_force_for_node().await.expect("seats"));
    assert_eq!(before.0, v2.seats[0].binding.row_id, "before: v2's binding");
    assert_eq!(before.1, v2.seats[0].transit_xwing_pubkey);
    assert_ne!(before.0, v1.seats[0].binding.row_id);
    assert_ne!(before.1, v1.seats[0].transit_xwing_pubkey);
    accept(&node, 0xD4, &v2).await;
    let after = binding_of(node.seats_in_force_for_node().await.expect("seats"));
    assert_eq!(after, before, "after: still v2's placement");
}

async fn one_voice_world(dsn: &str) {
    // ---- 4: one holder voice is held, in force for no reader.
    mock_root();
    let v1 = bundle_v2();
    let node = Engine::with_signer_test_genesis(signer(0xD2), dsn)
        .await
        .expect("engine");
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1]);
    let new = v2.serve_node_identity_ref(2).to_owned();
    import(&node, &v2).await;
    let dir = node.federation_directory();
    assert!(!is_canonical_by_bundle(dir.as_ref(), &new).await.unwrap());
    assert!(
        is_canonical_by_bundle(dir.as_ref(), v1.serve_node_identity_ref(0))
            .await
            .unwrap()
    );
    assert!(!node.is_canonical(&new).await.unwrap());
    assert!(!listed(&node).await.contains(&new));
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_seat_add_reads_at_the_anchor_then_at_the_node_reader() {
    world("sqlite::memory:").await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_one_voice_second_bundle_is_in_force_for_no_reader() {
    one_voice_world("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_seat_add_reads_at_the_anchor_then_at_the_node_reader() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_one_voice_second_bundle_is_in_force_for_no_reader() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    one_voice_world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_dropped_seat_stops_being_canonical_once_accepted() {
    drop_world("sqlite::memory:").await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_reseated_seat_reads_v1s_placement_until_accepted() {
    reseat_world("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_dropped_seat_stops_being_canonical_once_accepted() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    drop_world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_reseated_seat_reads_v1s_placement_until_accepted() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    reseat_world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
