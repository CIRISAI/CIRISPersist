//! LTS v61.4.5 (CIRISPersist#1181) — a signed transport-destination row
//! carrying the two NEW envelope members goes through the REAL door
//! (`put_signed_transport_destination`, in-memory sqlite) and reads back with
//! the members intact; the directory-level onion reads over those rows.
//! Same fixture route as `test_ceremony_1106.rs`; needs `--features test-anchor`.

#![cfg(all(feature = "test-anchor", feature = "sqlite"))]

use ciris_persist::federation::accord_test_support::Identity;
use ciris_persist::federation::genesis::*;
use ciris_persist::federation::self_at_login::{
    onion_hop_pair_for, transit_kex_pair_for, SignedTransportDestination,
};
use ciris_persist::federation::{FederationDirectory, TransportDestinationApplyOutcome};
use ciris_persist::store::backend::Backend as _;
use ciris_persist::store::sqlite::SqliteBackend;
use serde_json::json;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

const SEEDS: [[u8; 32]; 3] = [[0x31; 32], [0x32; 32], [0x33; 32]];
const NODE_SEED: [u8; 32] = [0x4E; 32];

struct Armed;
impl Armed {
    fn with(block: &TestAnchorBlock) -> Self {
        for (k, v) in block.env_pairs() {
            std::env::set_var(k, v);
        }
        for k in ["ENVIRONMENT", "CIRIS_ENV", "CIRIS_ENVIRONMENT"] {
            std::env::remove_var(k);
        }
        Self
    }
}
impl Drop for Armed {
    fn drop(&mut self) {
        clear_test_ceremony_outputs();
        for k in TEST_ANCHOR_ENV_VARS {
            std::env::remove_var(k);
        }
    }
}

fn pk(x: u8, m: u8) -> serde_json::Value {
    json!({
        "x25519_base64": B64.encode([x; 32]),
        "ml_kem_768_base64": B64.encode(vec![m; 1184]),
    })
}

/// The bundle's serve row re-issued at `epoch` with `edit` applied to its
/// envelope, re-signed by the node's own software pair.
fn reissue(
    base: &SignedTransportDestination,
    epoch: u64,
    edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) -> SignedTransportDestination {
    let mut row = base.transport_destination.clone();
    row.epoch = epoch;
    let mut env = base.signed_envelope.clone();
    let o = env.as_object_mut().unwrap();
    o.insert("epoch".into(), json!(epoch));
    edit(o);
    let node = Identity::from_seeds(
        TEST_CEREMONY_NODE_KEY_ID,
        &NODE_SEED,
        &test_anchor_mldsa_seed(&NODE_SEED),
    )
    .unwrap();
    let bytes = ciris_persist::verify::canonical::ceg_produce_canonicalize(&env).unwrap();
    let (ed, ml) = node.sign_bytes(&bytes);
    SignedTransportDestination {
        transport_destination: row,
        attesting_key_id: TEST_CEREMONY_NODE_KEY_ID.to_owned(),
        signed_envelope: env,
        signature: ciris_verify_core::transport_binding::TransportBindingSignature {
            ed25519_signature_base64: ed,
            mldsa65_signature_base64: Some(ml),
        },
    }
}

async fn live(d: &SqliteBackend) -> SignedTransportDestination {
    d.list_signed_transport_destinations_for(TEST_CEREMONY_NODE_KEY_ID)
        .await
        .unwrap()
        .into_iter()
        .find(|b| b.transport_destination.retired_at.is_none())
        .expect("a live binding")
}

#[serial_test::serial(test_anchor_env)]
#[tokio::test]
async fn new_members_round_trip_through_the_real_door_and_the_reads_resolve() {
    let c = mint_test_ceremony(
        &SEEDS,
        &NODE_SEED,
        chrono::Utc::now() - chrono::Duration::seconds(60),
    )
    .expect("mint");
    let _armed = Armed::with(&c.block);
    let d = SqliteBackend::open_in_memory().await.unwrap();
    d.run_migrations().await.unwrap();
    d.seed_genesis_accord_holders(&effective_accord_holder_records())
        .await
        .unwrap();
    install_test_ceremony_outputs(c.bundle.clone());
    seed_family_and_canonical(&d).await.expect("boot seed");
    let base = c.bundle.serve_transport_destinations[0].clone();
    let transit_x = base.transit_kex_pair().unwrap().unwrap().x25519;

    // Before: no hop pair, no opt-out.
    assert!(onion_hop_pair_for(&d, TEST_CEREMONY_NODE_KEY_ID)
        .await
        .unwrap()
        .is_none());

    // G: both new members through the real signed door (epoch 2 supersedes).
    let r2 = reissue(&base, 2, |o| {
        o.insert("onion_hop_pubkeys".into(), pk(0x81, 0x82));
        o.insert("onion_relay".into(), json!({"opt_out": true}));
    });
    assert_eq!(
        d.put_signed_transport_destination(&r2).await.unwrap(),
        TransportDestinationApplyOutcome::Superseded
    );
    let back = live(&d).await;
    assert_eq!(back.signed_envelope, r2.signed_envelope, "envelope intact");
    assert_eq!(back.signature, r2.signature, "signature intact");
    assert_eq!(
        serde_json::to_string(&back).unwrap(),
        serde_json::to_string(&r2).unwrap(),
        "the served wrapper is byte-identical"
    );
    assert!(back.onion_relay_opt_out().unwrap());
    // Rule 3: the opt-out row contributes NO hop key, though one is on it.
    assert!(onion_hop_pair_for(&d, TEST_CEREMONY_NODE_KEY_ID)
        .await
        .unwrap()
        .is_none());
    // The same hop key without the marker resolves (epoch 3).
    let r2b = reissue(&base, 3, |o| {
        o.insert("onion_hop_pubkeys".into(), pk(0x81, 0x82));
    });
    d.put_signed_transport_destination(&r2b).await.unwrap();
    let hop = onion_hop_pair_for(&d, TEST_CEREMONY_NODE_KEY_ID)
        .await
        .unwrap()
        .expect("a well-formed distinct hop pair resolves");
    assert_eq!(hop.x25519, [0x81; 32]);
    assert_eq!(
        transit_kex_pair_for(&d, TEST_CEREMONY_NODE_KEY_ID)
            .await
            .unwrap()
            .unwrap()
            .x25519,
        transit_x,
        "the transit read is unaffected"
    );

    // Hop half equal to the transit half: the read refuses (None).
    let r3 = reissue(&base, 4, |o| {
        let t = o["transit_kex_pubkeys"].clone();
        o.insert(
            "onion_hop_pubkeys".into(),
            json!({"x25519_base64": t["x25519_base64"], "ml_kem_768_base64": B64.encode(vec![0x82u8; 1184])}),
        );
    });
    d.put_signed_transport_destination(&r3).await.unwrap();
    assert!(onion_hop_pair_for(&d, TEST_CEREMONY_NODE_KEY_ID)
        .await
        .unwrap()
        .is_none());

    // A malformed hop member (half pair) admits on this line and reads None,
    // not an error; a malformed opt-out reads Err on the row.
    let r4 = reissue(&base, 5, |o| {
        o.insert(
            "onion_hop_pubkeys".into(),
            json!({"x25519_base64": B64.encode([0x81u8; 32])}),
        );
        o.insert("onion_relay".into(), json!({"opt_out": false}));
    });
    d.put_signed_transport_destination(&r4).await.unwrap();
    assert!(onion_hop_pair_for(&d, TEST_CEREMONY_NODE_KEY_ID)
        .await
        .unwrap()
        .is_none());
    let back = live(&d).await;
    assert!(back.onion_hop_pair().is_err());
    assert!(back.onion_relay_opt_out().is_err());
    assert_eq!(back.signed_envelope, r4.signed_envelope);

    // A malformed marker on a live Rooted binding: no hop key either, with a
    // valid distinct hop pair on the row (epoch 6).
    let r6 = reissue(&base, 6, |o| {
        o.insert("onion_hop_pubkeys".into(), pk(0x81, 0x82));
        o.insert("onion_relay".into(), json!({"opt_out": false}));
    });
    d.put_signed_transport_destination(&r6).await.unwrap();
    assert!(onion_hop_pair_for(&d, TEST_CEREMONY_NODE_KEY_ID)
        .await
        .unwrap()
        .is_none());
}
