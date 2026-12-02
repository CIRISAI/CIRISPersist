//! v62.0.3 lane ACCORD: the accord holders, a holder's signature and a
//! canonical seat's change, asked of the kernel's root lane
//! (`ask::accord_root`, `Engine::{accord_holders,
//! verify_accord_holder_signature, withdraw_canonical_role,
//! supersede_canonical}`), on the REAL genesis (`tests/seed_genesis.rs`).
//!
//! A successor bundle cannot be made in a test (it needs the holders'
//! keys), so the success of a withdraw/supersede is not witnessed here; every
//! refusal before and after the kernel is.
#![cfg(any(feature = "sqlite", feature = "postgres"))]

use ciris_persist::ask::accord_root::{
    holders_in_force, node_reader, seat_change, HolderSignatureError,
};
use ciris_persist::ask::root::in_force;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::Error;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::Arc;

const BUNDLE_OID: &str = "cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5";

async fn engine() -> Engine {
    let s = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x63; 32]),
        "ask-accord-root".into(),
        None,
        None,
    ));
    Engine::with_signer(s, "sqlite::memory:")
        .await
        .expect("engine")
}

/// An engine whose key signs composite (an ML-DSA-65 half), so it can author
/// its own acceptance edge.
async fn composite_engine() -> Engine {
    let mldsa =
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x64; 32], "ask-accord-root")
            .unwrap();
    let s = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x64; 32]),
        "ask-accord-root-composite".into(),
        Some(Arc::new(mldsa)),
        Some("ask-accord-root".into()),
    ));
    Engine::with_signer(s, "sqlite::memory:")
        .await
        .expect("engine")
}

fn pkg(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/genesis/humanity-accord-v1/package")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
}

fn genesis_statements() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = (0..3).map(|n| pkg(&format!("voice-{n}.cose"))).collect();
    for r in [
        "holder-record-0.cose",
        "holder-record-1.cose",
        "holder-record-2.cose",
        "seat-record-0.cose",
        "seat-binding-0.cose",
    ] {
        v.push(pkg(r));
    }
    v
}

fn seat_key() -> String {
    decode_statement(&pkg("seat-record-0.cose")).unwrap().sub
}

fn oid() -> RowId {
    RowId(hex::decode(BUNDLE_OID).unwrap().try_into().unwrap())
}

/// The holders the Engine answers are the kernel's holders in force, each
/// with its placed composite key.
#[tokio::test(flavor = "multi_thread")]
async fn accord_holders_are_the_kernels_holders() {
    let e = engine().await;
    let d = e.federation_directory();
    let kernel = in_force(d.as_ref(), None, None).await.unwrap().holders;
    assert_eq!(kernel.len(), 3);
    let got = e.accord_holders().await.unwrap();
    let ids: std::collections::BTreeSet<String> =
        got.iter().map(|h| h.identity_ref.clone()).collect();
    assert_eq!(ids, kernel);
    assert_eq!(
        holders_in_force(d.as_ref(), None).await.unwrap().len(),
        3,
        "the free function answers the same"
    );
    // the roster every accord gate counts over is the kernel's too
    let t = e.accord_threshold().await.unwrap();
    assert_eq!((t.n, t.m), (3, 2));
}

/// A node that authored no acknowledgement edge has no reader of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_no_acknowledgement_reads_at_the_anchor() {
    let e = engine().await;
    let d = e.federation_directory();
    assert!(node_reader(d.as_ref(), "urn:nobody")
        .await
        .unwrap()
        .is_none());
    assert!(e.node_root_reader().await.unwrap().is_none());
}

/// A seat is no holder: its signature is refused by name before any key is
/// read. A holder's lone component half is refused by the composite rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_signature_is_one_composite_by_a_holder_in_force() {
    let e = engine().await;
    let msg = b"the agent's accord manifest";
    let r = e
        .verify_accord_holder_signature(msg, &seat_key(), &[0u8; 3373])
        .await
        .unwrap_err();
    assert!(matches!(r, HolderSignatureError::NotHolder(_)), "{r}");
    assert!(r.to_string().starts_with("accord_signer_not_holder"), "{r}");

    let holder = e.accord_holders().await.unwrap()[0].identity_ref.clone();
    let half = e
        .verify_accord_holder_signature(msg, &holder, &[0u8; 64])
        .await
        .unwrap_err();
    assert!(
        half.to_string().starts_with("verify_component_signature"),
        "{half}"
    );
    let bad = e
        .verify_accord_holder_signature(msg, &holder, &[0u8; 3373])
        .await
        .unwrap_err();
    assert!(matches!(bad, HolderSignatureError::Composite(_)), "{bad}");
}

/// The kernel's seat answer, read: the seat in force is still seated; a key
/// never seated was never withdrawn; a bundle that is no head is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_seat_change_reads_the_kernels_heads_and_seats() {
    let e = engine().await;
    let d = e.federation_directory();
    let still = seat_change(d.as_ref(), &seat_key(), None, &oid(), None)
        .await
        .unwrap_err()
        .to_string();
    assert!(still.contains("canonical_still_seated"), "{still}");
    let never = seat_change(d.as_ref(), "urn:never-seated", None, &oid(), None)
        .await
        .unwrap_err()
        .to_string();
    assert!(never.contains("canonical_never_seated"), "{never}");
    let other = RowId([7u8; 32]);
    let not_head = seat_change(d.as_ref(), &seat_key(), None, &other, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        not_head.contains("canonical_bundle_not_in_force"),
        "{not_head}"
    );
}

/// The Engine ops refuse before acknowledging anything: no bundle offered,
/// or a bundle that still seats the key, or does not seat the successor.
#[tokio::test(flavor = "multi_thread")]
async fn withdraw_and_supersede_refuse_a_bundle_that_does_not_make_the_change() {
    let e = engine().await;
    // no bundle offered: the import door refuses it
    let empty = e
        .withdraw_canonical_role(&seat_key(), &[])
        .await
        .unwrap_err();
    assert!(empty.to_string().contains("no_voice"), "{empty}");
    let seats_it = e
        .withdraw_canonical_role(&seat_key(), &genesis_statements())
        .await
        .unwrap_err();
    assert!(
        matches!(&seats_it, Error::CanonicalWithdrawalAuthorityInvalid { reason, .. }
            if reason.starts_with("canonical_bundle_seats_it")),
        "{seats_it}"
    );
    let no_successor = e
        .supersede_canonical("urn:old", "urn:new", &genesis_statements())
        .await
        .unwrap_err();
    assert!(
        matches!(&no_successor, Error::CanonicalWithdrawalAuthorityInvalid { reason, .. }
            if reason.starts_with("canonical_successor_not_seated")),
        "{no_successor}"
    );
    // a serve node is seated only by a bundle that seats it
    let not_seated = e
        .add_canonical("urn:new-serve-node", &genesis_statements())
        .await
        .unwrap_err();
    assert!(
        matches!(&not_seated, Error::CanonicalWithdrawalAuthorityInvalid { reason, .. }
            if reason.starts_with("canonical_successor_not_seated")),
        "{not_seated}"
    );
    // nothing was acknowledged
    assert!(e.node_root_reader().await.unwrap().is_none());
    // the seat is still canonical; an earlier-form key id never is
    assert!(e.is_canonical(&seat_key()).await.unwrap());
    assert!(!e.is_canonical("A1").await.unwrap());
}

/// A seated serve node is added by the bundle that seats it: on the real
/// genesis (whose bundle seats it) the kernel answers the seat in force for
/// this node, which now reads its own acknowledgement.
#[tokio::test(flavor = "multi_thread")]
async fn add_canonical_reads_the_seat_in_force_after_acknowledging() {
    let e = composite_engine().await;
    // the node's own key record, so its acceptance edge is admitted
    e.register_self_federation_key("node", None, None)
        .await
        .expect("self key record");
    let bundle = e
        .add_canonical(&seat_key(), &genesis_statements())
        .await
        .expect("the genesis seats it");
    assert_eq!(bundle, oid());
    let rd = e.node_root_reader().await.unwrap().expect("acknowledged");
    assert_eq!(rd.acks, vec![oid()]);
    assert_eq!(rd.after, Some(vec![Vec::new()]));
    assert!(e.is_canonical(&seat_key()).await.unwrap());
    assert_eq!(e.accord_threshold().await.unwrap().n, 3);
}
