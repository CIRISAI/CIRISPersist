//! v63.3.0 (CIRISServer#1052) — **the successor trust-root bundles held
//! short of their count.** A later bundle carrying one holder voice where two
//! are needed is kept, listed with the voice held and the count the door asks
//! for, and is not in force. The second holder's voice completes it: the list
//! is empty and the successor is in force.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, later_v2, TestCeremonyV2};
use ciris_persist::federation::edition2::genesis::{genesis_in_force, put_genesis_bundle};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "held-successors").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("held-successors-{seed}"),
        Some(Arc::new(mldsa)),
        Some("held-successors".into()),
    ))
}

async fn import(engine: &Engine, c: &TestCeremonyV2) {
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    put_genesis_bundle(engine.federation_directory().as_ref(), &statements, None)
        .await
        .expect("the door takes the bundle");
}

async fn world(dsn: &str) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Engine::with_signer_test_genesis(signer(0xD2), dsn)
        .await
        .expect("engine");
    let v1 = bundle_v2();
    assert!(
        node.held_successors().await.expect("read").is_empty(),
        "nothing is held short at first"
    );

    let one = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1]);
    import(&node, &one).await;
    let listed = node.held_successors().await.expect("read");
    assert_eq!(listed.len(), 1, "one successor is held short: {listed:?}");
    let h = &listed[0];
    assert_eq!(h.object, RowId(one.object_id));
    assert_eq!(h.prev, RowId(v1.object_id));
    assert_eq!(h.voices_held.len(), 1, "one voice held: {h:?}");
    assert_eq!(h.voices_needed, 2, "two of three are needed: {h:?}");
    assert!(!h.payload.is_empty());
    let dir = node.federation_directory();
    let head = genesis_in_force(dir.as_ref())
        .await
        .expect("in force")
        .head
        .expect("a head");
    assert_eq!(
        head.object_id, v1.object_id,
        "the first bundle is still the one in force"
    );
    // CC 2.6.1.11 with 3.3.4 (rc24 c31dc103): a node may serve a successor
    // held short of its count to anyone, as pending.
    {
        use ciris_persist::ask::audience::{may_receive, MayReceive};
        let stranger = ciris_persist::federation::edition2::fixture_genesis::identity_ref_of(0x7E);
        let m = may_receive(dir.as_ref(), &RowId(one.object_id), &stranger)
            .await
            .expect("may_receive");
        assert_eq!(m, MayReceive::Yes, "a short successor goes to anyone");
    }

    // The second holder's voice, offered alone.
    let two = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[2]);
    assert_eq!(two.object_id, one.object_id, "one bundle, two voices");
    import(&node, &two).await;
    assert!(
        node.held_successors().await.expect("read").is_empty(),
        "the count is met: nothing is held short"
    );
    let head = genesis_in_force(dir.as_ref())
        .await
        .expect("in force")
        .head
        .expect("a head");
    assert_eq!(head.object_id, one.object_id, "the successor is in force");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_short_successor_is_listed_until_its_count_is_met() {
    world("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_short_successor_is_listed_until_its_count_is_met() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}
