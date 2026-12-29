//! A node that was halted and lost this device's own facts: does it know that it is halted (CIRISPersist#1389)?
//!
//! The latch of a halt is such a fact, and the signed halt is a statement in the other log. Since v63.8.0 `read_latch`
//! applies every held halt that the latch has no record of, so the statements answer where the facts are gone. Here the
//! latch goes, then also the record that the halt was judged, and at last both in a store that knows it lost records, with
//! every read that finds nothing saying "none".
#![cfg(feature = "ceg-under-test")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, install_ceremony_v2, mock_attestation_root_der, recover_v2, FAMILY_KEY_ID,
    HOLDER_SEEDS,
};
use ciris_persist::federation::edition2::genesis::{add_test_attestation_root, genesis_in_force};
use ciris_persist::federation::edition2::halt::{
    checkpoint_fuse, halt_in_force, put_accord_row, put_invocation, HaltRoster,
    FAMILY_CONSTITUTIONAL,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::ceg::{for_tests, CegBackend, Errs};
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

/// What the host is told: how many answers of this read may have been wrong, and which way that errs.
fn told(ceg: &CegBackend, read: &str) -> (u64, Errs) {
    let news = ceg.news();
    let line = news.answers.iter().find(|a| a.read == read);
    let line = line.expect("the read is in the news");
    (line.given, line.errs)
}

/// Lose the latch, and the record that this halt was judged, so that the store knows that it lost records.
async fn lose_records(path: &std::path::Path, halt: RowId) {
    // Not in the last commit, for damage there reads as a write that was cut
    let ceg = CegBackend::open(path).await.expect("open");
    let later = ceg.for_tests().put_fact("DEVICE", b"later", b"{}").await;
    later.expect("put");
    drop(ceg);
    let latch = sha2::Sha256::digest(FAMILY_KEY_ID);
    assert!(for_tests::lose_fact(path, &latch).expect("lose") > 0);
    let ceg = CegBackend::open(path).await.expect("open");
    let tests = ceg.for_tests();
    assert!(tests.fact("FOLD", &halt.0).await.unwrap().is_some());
    tests.delete_fact("FOLD", &halt.0).await.unwrap();
    assert!(ceg.news().records_lost);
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
            // out of the log, so that nobody knows whose they were
            lose_records(&path, row).await;
        }
        let ceg = CegBackend::open(&path).await.expect("open");
        let tests = ceg.for_tests();
        if lost.starts_with("the latch") {
            assert!(tests.fact("HALTS", &latch).await.unwrap().is_some());
            // both copies
            for copy in tests.fact_keys("HALTS").await.unwrap() {
                tests.delete_fact("HALTS", &copy).await.unwrap();
            }
        }
        if lost == "the latch and the record" {
            assert!(tests.fact("FOLD", &row.0).await.unwrap().is_some());
            tests.delete_fact("FOLD", &row.0).await.unwrap();
        }
        assert_eq!(ceg.news().records_lost, lost == "records");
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

/// A halt whose signer a later bundle has put on another key. While the record is there that this node judged the halt, it
/// stands; without the record and the latch **the node goes on**. The news says that a halt may have been lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_halt_by_a_key_that_has_no_seat_any_more_is_lost_with_the_records() {
    let statement = halt();
    let row = RowId::of_statement(&statement).unwrap();
    let latch = sha2::Sha256::digest(FAMILY_KEY_ID);
    for lost in ["nothing", "the latch", "records"] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        {
            let engine = open(&format!("ceg://{}", path.display())).await;
            let d = engine.federation_directory();
            put_accord_row(d.as_ref(), &statement).await.expect("kept");
            let later = recover_v2(bundle_v2(), HOLDER_SEEDS[0]);
            install_ceremony_v2(d.as_ref(), &later)
                .await
                .expect("the later bundle");
        }
        if lost == "records" {
            lose_records(&path, row).await;
        }
        let ceg = CegBackend::open(&path).await.expect("open");
        if lost == "the latch" {
            assert!(ceg
                .for_tests()
                .fact("HALTS", &latch)
                .await
                .unwrap()
                .is_some());
            for copy in ceg.for_tests().fact_keys("HALTS").await.unwrap() {
                ceg.for_tests().delete_fact("HALTS", &copy).await.unwrap();
            }
        }
        assert_eq!(stands(&ceg, row).await, lost != "records", "{lost}");
        // the statement is held all the same, for who looks
        assert_eq!(ceg.edition2_voices(&row).await.unwrap().len(), 1);
        let given =
            ["get_halt_latch", "get_active_halt", "fold_state"].map(|r| told(&ceg, r).0 > 0);
        assert_eq!(given, [lost == "records"; 3], "{lost}");
        println!(
            "NEWS {lost}: {:?}",
            ["get_halt_latch", "get_active_halt", "fold_state"].map(|r| told(&ceg, r))
        );
        let left = ceg.halts_not_applied().await.unwrap();
        if lost != "records" {
            assert_eq!(left, []);
            continue;
        }
        assert_eq!(left.len(), 1);
        assert_eq!((left[0].row, &left[0].accord[..]), (row.0, FAMILY_KEY_ID));
        assert!(!left[0].judged);
        // offered again by the usual door it is judged under the bundle in force, and stays out
        let again = put_accord_row(&ceg, &statement).await;
        println!("AGAIN {again:?}");
        assert!(again.is_err() && !stands(&ceg, row).await);
        // the door that is named applies it, for good
        let state = genesis_in_force(&ceg).await.unwrap();
        let mut applied = 0;
        for bundle in &state.valid {
            let roster = HaltRoster::from_placement(bundle);
            let put = put_invocation(&ceg, &statement, Some(&roster)).await;
            applied += usize::from(put.is_ok());
        }
        assert_eq!(applied, 1, "one bundle seats the signer");
        assert!(stands(&ceg, row).await);
        assert_eq!(ceg.halts_not_applied().await.unwrap(), []);
        checkpoint_fuse(&ceg, FAMILY_KEY_ID).await.unwrap();
        drop(ceg);
        let ceg = CegBackend::open(&path).await.expect("open");
        assert!(stands(&ceg, row).await, "also after an open");
    }
}

/// The halt's statement is damaged. The latch alone keeps the halt. Without the latch too **the node goes on**, and the news has
/// the damaged statement.
#[tokio::test(flavor = "multi_thread")]
async fn a_halt_whose_statement_is_damaged_stands_by_its_latch_alone() {
    let statement = halt();
    let row = RowId::of_statement(&statement).unwrap();
    for lost in ["the statement", "the statement and records"] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        {
            let engine = open(&format!("ceg://{}", path.display())).await;
            let d = engine.federation_directory();
            put_accord_row(d.as_ref(), &statement).await.expect("kept");
        }
        if lost != "the statement" {
            lose_records(&path, row).await;
        }
        let ceg = CegBackend::open(&path).await.expect("open");
        assert_eq!(ceg.for_tests().damage_row(&row.0).await.unwrap(), 1);
        assert_eq!(stands(&ceg, row).await, lost == "the statement", "{lost}");
        let news = ceg.news();
        println!("NEWS {lost}: {:?} {:?}", news.damaged, news.damage_at_open);
        let what = ceg.damaged_statements().await.unwrap();
        assert_eq!(what.len(), 1);
        assert_eq!(what[0].stopped, Some("a halt"));
        assert_eq!(what[0].family.as_deref(), Some(FAMILY_CONSTITUTIONAL));
        assert_eq!((what[0].row, what[0].row_can_be_read), (row.0, false));
        // it cannot be read, so it is not among the halts that could be applied
        assert_eq!(ceg.halts_not_applied().await.unwrap(), []);
        let damaged = news.damaged.iter().find(|d| d.kind == "statement");
        assert_eq!(damaged.map(|d| d.met), Some(1));
        assert_eq!(news.records_lost, lost != "the statement");
    }
}
