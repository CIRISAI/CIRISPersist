//! A node that was halted and lost this device's own facts: does it know that it is halted (CIRISPersist#1389)?
//!
//! The latch of a halt is such a fact, and the signed halt is a statement in the other log. Since v63.8.0 `read_latch`
//! applies every held halt that the latch has no record of, so the statements answer where the facts are gone. Here the
//! latch goes, then also the record that the halt was judged, and at last both in a store that knows it lost records, with
//! every read that finds nothing saying "none".
#![cfg(feature = "ceg-under-test")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, mock_attestation_root_der, FAMILY_KEY_ID,
};
use ciris_persist::federation::edition2::genesis::add_test_attestation_root;
use ciris_persist::federation::edition2::halt::{
    halt_in_force, put_accord_row, FAMILY_CONSTITUTIONAL,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::ceg::{for_tests, CegBackend};
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::sign_row_statement;
use ed25519_dalek::SigningKey;
use sha2::Digest as _;
use std::sync::Arc;

async fn open(address: &str) -> Engine {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xC7; 32], "halt-lost").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC7; 32]),
        "halt-lost".into(),
        Some(Arc::new(mldsa)),
        Some("halt-lost".into()),
    ));
    Engine::with_signer_test_genesis(signer, address)
        .await
        .expect("open")
}

/// The first holder's halt.
fn halt() -> Vec<u8> {
    let t = |s: &str| Value::Text(s.into());
    let (s, at) = (bundle_v2(), chrono::Utc::now().timestamp_millis() as u64);
    let mut m = vec![
        (t("accord_root"), t(FAMILY_KEY_ID)),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(s.holder_identity_ref(0))),
        (t("invocation_id"), t("halt-lost")),
        (t("nonce"), Value::Bytes(vec![7; 32])),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    let (key, iss) = (s.holder_key(0), s.holder_identity_ref(0));
    let (sub, family) = (FAMILY_KEY_ID, FAMILY_CONSTITUTIONAL);
    sign_row_statement(&key, iss, sub, "scores", family, &Value::Map(m), vec![]).unwrap()
}

async fn stands(d: &CegBackend, halt: RowId) -> bool {
    let h = halt_in_force(d, FAMILY_KEY_ID, chrono::Utc::now()).await;
    h.expect("read").is_some_and(|h| h.halt_row == Some(halt))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_lost_its_facts_is_still_halted() {
    let statement = halt();
    let row = RowId::of_statement(&statement).unwrap();
    let latch = sha2::Sha256::digest(FAMILY_KEY_ID);
    for lost in [
        "nothing",
        "the latch",
        "the latch and the record",
        "records",
    ] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        {
            let engine = open(&format!("ceg://{}", path.display())).await;
            let d = engine.federation_directory();
            assert!(halt_in_force(d.as_ref(), FAMILY_KEY_ID, chrono::Utc::now())
                .await
                .unwrap()
                .is_none());
            put_accord_row(d.as_ref(), &statement).await.expect("kept");
        }
        if lost == "records" {
            // out of the log, so that nobody knows whose they were. Not in the last commit, for damage there reads as a
            // write that was cut
            let ceg = CegBackend::open(&path).await.expect("open");
            let later = ceg.for_tests().put_fact("DEVICE", b"later", b"{}").await;
            later.expect("put");
            drop(ceg);
            let places = for_tests::lose_fact(&path, &latch).expect("lose");
            assert!(places > 0);
        }
        let ceg = CegBackend::open(&path).await.expect("open");
        let tests = ceg.for_tests();
        if lost.starts_with("the latch") {
            assert!(tests.fact("HALTS", &latch).await.unwrap().is_some());
            tests.delete_fact("HALTS", &latch).await.unwrap();
        }
        if lost != "nothing" && lost != "the latch" {
            assert!(tests.fact("FOLD", &row.0).await.unwrap().is_some());
            tests.delete_fact("FOLD", &row.0).await.unwrap();
        }
        assert_eq!(ceg.news().records_lost.is_some(), lost == "records");
        for read in [
            "get_halt_latch",
            "get_active_halt",
            "fold_state",
            "fold_held",
        ] {
            tests.let_go_on(read);
        }
        if lost != "nothing" {
            assert_eq!(ceg.get_halt_latch(FAMILY_KEY_ID).await.unwrap(), None);
            assert!(ceg.get_active_halt(FAMILY_KEY_ID).await.unwrap().is_none());
        }
        assert!(
            stands(&ceg, row).await,
            "{lost} was lost, and the node goes on"
        );
        // and it is written down again
        assert!(ceg.get_halt_latch(FAMILY_KEY_ID).await.unwrap().is_some());
        assert!(ceg.get_active_halt(FAMILY_KEY_ID).await.unwrap().is_some());
    }
}
