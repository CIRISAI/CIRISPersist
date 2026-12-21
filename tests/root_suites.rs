//! v63.3.0 (CIRISPersist#1353; CC 2.1, CC 2.6.1.13) — **the suites in force
//! across a re-signing of the trust root.** A node holding the first bundle
//! reads the default suites. The holders sign a successor that keeps the
//! suites unnamed, then one that names its own `charter.suites`, then one
//! that leaves the member out again; the node takes each through the door and
//! reads, each time, the bundle in force and the suites it names (the default
//! set where it names none).
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::root::in_force;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, later_v2, suites_v2, TestCeremonyV2,
};
use ciris_persist::federation::edition2::genesis::CharterSuites;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::k5::suites::Suites;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "root-suites").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("root-suites-{seed}"),
        Some(Arc::new(mldsa)),
        Some("root-suites".into()),
    ))
}

async fn import(node: &Engine, c: &TestCeremonyV2) {
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    ciris_persist::federation::edition2::genesis::put_genesis_bundle(
        node.federation_directory().as_ref(),
        &statements,
        None,
    )
    .await
    .expect("the door takes the bundle");
}

/// The bundle in force and the suites in force, read as a node that
/// acknowledged nothing reads them.
async fn read(node: &Engine) -> (Option<RowId>, Suites) {
    let r = in_force(node.federation_directory().as_ref(), None, None)
        .await
        .expect("the root reads");
    (r.bundle, r.suites)
}

async fn the_suites_follow_each_re_signing(dsn: &str) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Engine::with_signer_test_genesis(signer(0xE1), dsn)
        .await
        .expect("node");
    let first = bundle_v2();
    let (b, s) = read(&node).await;
    assert_eq!(
        b,
        Some(RowId(first.object_id)),
        "the first bundle is in force"
    );
    assert_eq!(
        s,
        Suites::default_set(),
        "a bundle naming no suites: the default set"
    );

    // A successor that seats two further serve nodes and names no suites.
    let v2 = later_v2(first, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    import(&node, &v2).await;
    let (b, s) = read(&node).await;
    assert_eq!(b, Some(RowId(v2.object_id)), "the successor is in force");
    assert_eq!(s, Suites::default_set());

    // The re-signing that names its suites: two of three holders sign.
    let named = CharterSuites::new(
        vec![-70100, -8],
        vec!["xwing_hpke_aes256_gcm_hkdf_sha256".to_owned()],
        vec![-44, -16],
    )
    .expect("well-formed suites");
    let v3 = suites_v2(&v2, &[1, 2], Some(named));
    import(&node, &v3).await;
    let (b, s) = read(&node).await;
    assert_eq!(
        b,
        Some(RowId(v3.object_id)),
        "the re-signed bundle is in force"
    );
    assert_eq!(
        s.signature.iter().copied().collect::<Vec<_>>(),
        vec![-70100, -8],
        "{s:?}"
    );
    assert_eq!(
        s.key_exchange.iter().cloned().collect::<Vec<_>>(),
        vec!["xwing_hpke_aes256_gcm_hkdf_sha256".to_owned()],
        "{s:?}"
    );
    assert_eq!(
        s.digest.iter().copied().collect::<Vec<_>>(),
        vec![-44, -16],
        "{s:?}"
    );
    assert_ne!(s, Suites::default_set());

    // A further re-signing that leaves the member out: the default set again.
    let v4 = suites_v2(&v3, &[2, 3], None);
    import(&node, &v4).await;
    let (b, s) = read(&node).await;
    assert_eq!(b, Some(RowId(v4.object_id)), "the next bundle is in force");
    assert_eq!(
        s,
        Suites::default_set(),
        "a member left out is the default set"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_suites_follow_each_re_signing() {
    Box::pin(the_suites_follow_each_re_signing("sqlite::memory:")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_suites_follow_each_re_signing() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    Box::pin(the_suites_follow_each_re_signing(&dsn)).await;
    fresh_pg::drop_pg(&base, &name).await;
}
