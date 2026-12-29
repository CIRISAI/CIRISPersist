//! The first-contact hints follow the bundle the node accepted: a node that
//! accepted nothing is given the built-in bundle's seats; with a second bundle
//! held, counted and extending the node's line, the hints are the newer
//! bundle's as soon as it is held (CC 3.2 T6: an acknowledgement closes what
//! is behind it and admits nothing ahead, so accepting the older one does not
//! hold the node back), and name the same seats as `seats_in_force_for_node`.
//!
//! On sqlite, and on postgres when `CIRIS_PERSIST_TEST_PG_URL` is set.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{accept_root, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, later_v2, TestCeremonyV2, FAMILY_KEY_ID,
};
use ciris_persist::federation::edition2::genesis::put_genesis_bundle;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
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

/// The fixture genesis's custody evidence chains to the MOCK attestation root.
fn mock_root() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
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

/// The node accepts `v2`: its own key record (dated before the acceptance) is
/// held, then its `trust:accepts:v1` edge naming `v2`, through the producer.
async fn accept_again(node: &Engine, seed: u8, v2: &TestCeremonyV2) {
    let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 600_000;
    let (kid, iss) = signer_identity(&signer(seed)).await.expect("identity");
    let draft = accept_root(
        &Pen { kid, iss },
        FAMILY_KEY_ID,
        Some(&v2.object_id),
        &[],
        at + 500_000,
        &BindingScope::SelfScope,
    )
    .expect("acceptance draft");
    let edge = node.sign_draft(&draft).await.expect("sign acceptance");
    node.put_edition2_statement(&edge, None)
        .await
        .expect("the acceptance is held");
}

/// The identity-refs the node's hints name, and whether they are the same
/// seats `seats_in_force_for_node` gives.
async fn hinted(node: &Engine) -> BTreeSet<String> {
    let hints = node.canonical_bootstrap_hints().await.expect("hints");
    assert!(!hints.is_empty(), "the hints are not empty");
    let named: BTreeSet<String> = hints.into_iter().map(|(r, _)| r).collect();
    let seats: BTreeSet<String> = node
        .seats_in_force_for_node()
        .await
        .expect("seats")
        .into_iter()
        .map(|s| s.identity_ref)
        .collect();
    assert_eq!(
        named, seats,
        "the hints name the seats in force for the node"
    );
    // The Python door reads through the directory's own reader
    // (`directory_reader`, from the node key the backend was told): it names
    // the same seats as the engine's `node_root_reader`.
    let dir = node.federation_directory();
    let door: BTreeSet<String> =
        ciris_persist::federation::edition2::genesis::canonical_bootstrap_hints_of(dir.as_ref())
            .await
            .expect("the door's hints")
            .into_iter()
            .map(|(r, _)| r)
            .collect();
    assert_eq!(
        door, named,
        "the host door and the engine name the same seats"
    );
    named
}

async fn world(dsn: &str) {
    mock_root();
    let v1 = bundle_v2();
    let (a, b) = (
        v1.serve_node_identity_ref(0).to_owned(),
        v1.serve_node_identity_ref(1).to_owned(),
    );

    // A fresh store that has accepted nothing: the built-in bundle's seats.
    let fresh = Engine::with_signer_test_genesis(signer(0xE1), dsn)
        .await
        .expect("engine");
    assert_eq!(hinted(&fresh).await, BTreeSet::from([a.clone(), b.clone()]));

    // A second bundle held (adds a seat), counted: its seats, accepted or not.
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let new = v2.serve_node_identity_ref(2).to_owned();
    import(&fresh, &v2).await;
    assert_eq!(
        hinted(&fresh).await,
        BTreeSet::from([a.clone(), b.clone(), new.clone()]),
        "the newer bundle held and counted: its seats"
    );
    // Accepting the older one closes only what is behind it.
    accept(&fresh, 0xE1, v1).await;
    assert_eq!(
        hinted(&fresh).await,
        BTreeSet::from([a.clone(), b.clone(), new.clone()]),
        "the older bundle accepted: the newer one is still in force"
    );

    // Then the newer one accepted.
    accept_again(&fresh, 0xE1, &v2).await;
    assert_eq!(
        hinted(&fresh).await,
        BTreeSet::from([a, b, new]),
        "the newer bundle accepted: its seats"
    );
}

/// The node accepted a bundle it does not hold: print what the read gives.
async fn accepted_not_held(dsn: &str) {
    mock_root();
    let v1 = bundle_v2();
    let node = Engine::with_signer_test_genesis(signer(0xE2), dsn)
        .await
        .expect("engine");
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    accept(&node, 0xE2, &v2).await;
    match node.canonical_bootstrap_hints().await {
        Ok(h) => eprintln!(
            "ACCEPTED-NOT-HELD hints: ok, {} entries: {:?}",
            h.len(),
            h.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>()
        ),
        Err(e) => eprintln!("ACCEPTED-NOT-HELD hints: error: {e}"),
    }
    match node.seats_in_force_for_node().await {
        Ok(s) => eprintln!("ACCEPTED-NOT-HELD seats: ok, {} seats", s.len()),
        Err(e) => eprintln!("ACCEPTED-NOT-HELD seats: error: {e}"),
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_hints_follow_the_bundle_the_node_accepted() {
    world("sqlite::memory:").await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_the_hints_of_a_bundle_accepted_and_not_held() {
    accepted_not_held("sqlite::memory:").await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_hints_follow_the_bundle_the_node_accepted() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    world(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_the_hints_of_a_bundle_accepted_and_not_held() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    accepted_not_held(&dsn).await;
    fresh_pg::drop_pg(&base, &name).await;
}

/// A directory that was never told which node it belongs to, with two bundles
/// held: the host door's answer is an error that names the cause; told an
/// earlier-form key id it reads at the anchor (printed).
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_a_directory_with_no_node_identity_and_two_bundles() {
    use ciris_persist::federation::FederationDirectory;
    mock_root();
    let path =
        std::env::temp_dir().join(format!("hints_noid_{}.db", uuid::Uuid::new_v4().simple()));
    let dsn = format!("sqlite:///{}", path.display());
    let node = Engine::with_signer_test_genesis(signer(0xE3), &dsn)
        .await
        .expect("engine");
    let v1 = bundle_v2();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    import(&node, &v2).await;
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(_) = node.backend() {
        let folder = format!("{}.ceg", path.display());
        let b = ciris_persist::store::ceg::CegBackend::open(&folder);
        let b = b.await.expect("a second handle");
        without_a_node_identity(&b, |k| b.set_node_key_id(k)).await;
        drop((b, node));
        let _ = std::fs::remove_dir_all(&folder);
        return;
    }
    let b = ciris_persist::store::SqliteBackend::open(path.display().to_string())
        .await
        .expect("a second handle");
    without_a_node_identity(&b, |k| b.set_node_key_id(k)).await;
    let _ = std::fs::remove_file(&path);
}

#[cfg(feature = "sqlite")]
async fn without_a_node_identity<D>(b: &D, tell: impl Fn(&str))
where
    D: ciris_persist::federation::FederationDirectory,
{
    assert!(b.node_key_id().is_none());
    let r = ciris_persist::federation::edition2::genesis::canonical_bootstrap_hints_of(b).await;
    eprintln!("NO-NODE-IDENTITY door result: {r:?}");
    let e = r.expect_err("several bundles and no node identity: no hints");
    assert!(
        e.to_string().contains("node_identity_unknown"),
        "the error names the cause: {e}"
    );
    tell("earlier-form-key-id");
    let r = ciris_persist::federation::edition2::genesis::canonical_bootstrap_hints_of(b).await;
    eprintln!(
        "EARLIER-FORM door result: {:?}",
        r.map(|h| h.into_iter().map(|(i, _)| i).collect::<Vec<_>>())
    );
}
