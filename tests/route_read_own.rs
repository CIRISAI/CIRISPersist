//! A node reads its own route at one held bundle and at two: the route in force
//! of a node that is a seat (pinned to the binding the bundle cites) and of one
//! that is not, through `route_of_node` and `route_admission_set`. With two
//! bundles held the reader is the node's own: at its anchor until it accepts
//! the second bundle, at that bundle after.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::hello::route_admission_set;
use ciris_persist::ask::produce::{accept_root, BindingScope, Pen};
use ciris_persist::ask::reads::RouteAnswer;
use ciris_persist::ask::route_read::route_of_node;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, identity_ref_of, later_v2, TestCeremonyV2, FAMILY_KEY_ID,
};
use ciris_persist::federation::edition2::genesis::put_genesis_bundle;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "route-read-own").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("route-read-own-{seed}"),
        Some(Arc::new(mldsa)),
        Some("route-read-own".into()),
    ))
}

fn mock_root() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
}

async fn import(node: &Engine, c: &TestCeremonyV2) {
    let dir = node.federation_directory();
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

/// The node accepts `v2`: its own key record (dated before the acceptance) is
/// held, so the acceptance is proven, then its `trust:accepts:v1` edge naming
/// `v2`. Both are admitted and none is left pending.
async fn accept(node: &Engine, seed: u8, v2: &TestCeremonyV2) {
    use ciris_persist::federation::edition2::emit::key_record_draft;
    use ciris_persist::federation::edition2::ingest::StatementOutcome;
    use ciris_persist::federation::edition2::produce::composite_public_key;
    let admitted = |o: &StatementOutcome| {
        matches!(
            o,
            StatementOutcome::KeyPlane { .. }
                | StatementOutcome::Row { .. }
                | StatementOutcome::Voice { .. }
        )
    };
    let key = composite_public_key(&signer(seed)).await.expect("node key");
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 600_000;
    let rec = key_record_draft(&key, &["node"], at, None, None).expect("record draft");
    let rec = node.sign_draft(&rec).await.expect("sign record");
    let out = node
        .put_edition2_statement(&rec, None)
        .await
        .expect("the node's key record");
    assert!(admitted(&out), "the node's key record is admitted: {out:?}");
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
    let out = node
        .put_edition2_statement(&edge, None)
        .await
        .expect("the acceptance is held");
    assert!(admitted(&out), "the acceptance is admitted: {out:?}");
}

/// What the node's own read answers for `key` at `at`: the pinned binding row
/// (`None`: not pinned) and whether an admission set can be built.
async fn read(node: &Engine, key: &str, at: i64) -> (Option<RowId>, bool) {
    let dir = node.federation_directory();
    let reader = node.node_root_reader().await.expect("reader");
    let pinned = match route_of_node(dir.as_ref(), key, at, reader.as_ref())
        .await
        .expect("the route reads")
    {
        RouteAnswer::Pinned(row, _) => Some(row),
        _ => None,
    };
    let set = route_admission_set(dir.as_ref(), key, at, reader.as_ref(), &BTreeSet::new())
        .await
        .is_ok();
    (pinned, set)
}

async fn world(dsn: &str) {
    mock_root();
    let v1 = bundle_v2();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let node = Engine::with_signer_test_genesis(signer(0xD1), dsn)
        .await
        .expect("engine");
    let seat = v1.serve_node_identity_ref(0).to_owned();
    let seat_binding = RowId(v1.seats[0].binding.row_id);
    let added = v2.serve_node_identity_ref(2).to_owned();
    let added_binding = RowId(v2.seats[2].binding.row_id);
    let stranger = identity_ref_of(0x77);
    let at = i64::try_from(v2.asserted_at_ms + 1_000).unwrap();

    // One bundle held.
    assert_eq!(read(&node, &seat, at).await, (Some(seat_binding), true));
    assert_eq!(read(&node, &stranger, at).await, (None, false));

    // Two held, the node has accepted nothing: the second is counted and
    // extends the node's line, so it is in force and its added seat is read.
    import(&node, &v2).await;
    // The seats' own key records, as the seat-add witness holds them.
    for seat in v2.seats.iter() {
        node.put_edition2_statement(&seat.record.statement, None)
            .await
            .expect("the seat's key record");
    }
    assert_eq!(read(&node, &seat, at).await, (Some(seat_binding), true));
    assert_eq!(read(&node, &stranger, at).await, (None, false));
    assert_eq!(read(&node, &added, at).await, (Some(added_binding), true));

    // Two held, the second accepted: the same.
    accept(&node, 0xD1, &v2).await;
    let reader = node.node_root_reader().await.expect("reader");
    assert_eq!(
        reader.as_ref().map(|r| r.acks.clone()),
        Some(vec![RowId(v2.object_id)]),
        "the node's reader carries the acceptance"
    );
    assert_eq!(read(&node, &seat, at).await, (Some(seat_binding), true));
    assert_eq!(read(&node, &stranger, at).await, (None, false));
    assert_eq!(read(&node, &added, at).await, (Some(added_binding), true));
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_node_reads_its_own_route_at_one_bundle_and_at_two() {
    world("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_node_reads_its_own_route_at_one_bundle_and_at_two() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
