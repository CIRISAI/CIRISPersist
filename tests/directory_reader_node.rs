//! v62.10.1 — a directory's gates read for the node it belongs to only where
//! it matters. With several valid bundles held, a directory that names no node
//! is refused (`node_identity_unknown`),
//! never read at the anchor. An earlier-form key id names a node with no
//! composite key, which cannot accept a bundle: it reads from its anchor
//! along the counted line. With
//! one valid bundle the node's edges are not read and the gate answers as
//! before. (`genesis_seat_add_reader` covers a node reading v2.)
//!
//! Sqlite for the backend-level legs; both backends through an Engine.
#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{bundle_v2, later_v2, TestCeremonyV2};
use ciris_persist::federation::edition2::genesis::{is_canonical_by_bundle, put_genesis_bundle};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "dir-reader").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("dir-reader-{seed}"),
        Some(Arc::new(mldsa)),
        Some("dir-reader".into()),
    ))
}

fn mock_root() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
}

async fn import<F: FederationDirectory + ?Sized>(dir: &F, c: &TestCeremonyV2) {
    let mut statements: Vec<Vec<u8>> = c
        .rows_in_put_order()
        .into_iter()
        .map(|r| r.statement.clone())
        .collect();
    statements.extend(c.voices.iter().cloned());
    put_genesis_bundle(dir, &statements, None)
        .await
        .expect("the door takes the bundle");
}

fn refused(e: &impl std::fmt::Display) -> bool {
    e.to_string().contains("node_identity_unknown")
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_several_bundles_need_a_node_identity_ref() {
    mock_root();
    let v1 = bundle_v2();
    let seat = v1.serve_node_identity_ref(0).to_owned();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    // One store, two handles: the Engine's (it knows its node) installs the
    // genesis; a bare handle (no node key set) reads it.
    let path =
        std::env::temp_dir().join(format!("dir_reader_{}.db", uuid::Uuid::new_v4().simple()));
    let dsn = format!("sqlite:///{}", path.display());
    let node = Engine::with_signer_test_genesis(signer(0xE1), &dsn)
        .await
        .expect("engine");
    #[cfg(feature = "ceg")]
    if let ciris_persist::BackendDispatch::Ceg(_) = node.backend() {
        let folder = format!("{}.ceg", path.display());
        let b = ciris_persist::store::ceg::CegBackend::open(&folder);
        let b = b.await.expect("a second handle");
        two_handles(&node, &b, |k| b.set_node_key_id(k), &seat, &v2).await;
        drop((b, node));
        let _ = std::fs::remove_dir_all(&folder);
        return;
    }
    let b = ciris_persist::store::SqliteBackend::open(path.display().to_string())
        .await
        .expect("a second handle");
    two_handles(&node, &b, |k| b.set_node_key_id(k), &seat, &v2).await;
    let _ = std::fs::remove_file(&path);
}

#[cfg(feature = "sqlite")]
async fn two_handles<D: FederationDirectory>(
    node: &Engine,
    b: &D,
    tell: impl Fn(&str),
    seat: &str,
    v2: &TestCeremonyV2,
) {
    assert!(b.node_key_id().is_none());

    // One valid bundle, no node key: answers as before, no node read.
    assert!(is_canonical_by_bundle(b, seat).await.unwrap());

    import(node.federation_directory().as_ref(), v2).await;
    // Several valid bundles: no node key is refused.
    let e = is_canonical_by_bundle(b, seat).await.unwrap_err();
    assert!(refused(&e), "no node key: {e}");
    // An earlier-form id: no composite key, so read from the anchor, along
    // the counted line: v2 is held, counted and extends it, so it is in force.
    tell("earlier-form-key-id");
    assert!(is_canonical_by_bundle(b, seat).await.unwrap());
    assert!(is_canonical_by_bundle(b, v2.serve_node_identity_ref(2))
        .await
        .unwrap());
    // The signer's identity-ref reads (the node has acknowledged nothing):
    // the same line from its anchor.
    tell(&signer(0xE1).federation_id().await);
    assert!(is_canonical_by_bundle(b, seat).await.unwrap());
    assert!(is_canonical_by_bundle(b, v2.serve_node_identity_ref(2))
        .await
        .unwrap());
}

async fn engine_world(dsn: &str, bad: impl Fn(&Engine, &str)) {
    mock_root();
    let v1 = bundle_v2();
    let seat = v1.serve_node_identity_ref(0).to_owned();
    let v2 = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1, 2]);
    let node = Engine::with_signer_test_genesis(signer(0xE2), dsn)
        .await
        .expect("engine");
    let dir = node.federation_directory();
    // The Engine told the backend the signer's identity-ref.
    assert_eq!(
        dir.node_key_id().as_deref(),
        Some(signer(0xE2).federation_id().await.as_str())
    );
    // One valid bundle: any node key answers (none is read).
    for k in ["earlier-form-key-id"] {
        bad(&node, k);
        assert!(is_canonical_by_bundle(dir.as_ref(), &seat).await.unwrap());
    }
    import(dir.as_ref(), &v2).await;
    bad(&node, "earlier-form-key-id");
    assert!(is_canonical_by_bundle(dir.as_ref(), &seat).await.unwrap());
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_engine_reads_a_node_key_over_several_bundles() {
    engine_world("sqlite::memory:", |e, k| {
        #[cfg(feature = "ceg")]
        if let ciris_persist::BackendDispatch::Ceg(b) = e.backend() {
            return b.set_node_key_id(k);
        }
        e.sqlite_backend().unwrap().set_node_key_id(k);
    })
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_engine_reads_a_node_key_over_several_bundles() {
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        return;
    };
    engine_world(&dsn, |e, k| {
        e.postgres_backend().unwrap().set_node_key_id(k);
    })
    .await;
    fresh_pg::drop_pg(&base, &name).await;
}
