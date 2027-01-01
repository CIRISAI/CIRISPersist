//! What a cut inside `put_invocation` leaves of a constitutional halt (CIRISPersist#1389, `KEYS.md`, section 5b).
//!
//! The door writes the statement, then its record that it judged the halt, then the latch. A trigger in the database
//! lets one of these writes fail, so the door itself stops there, as a killed process would. Then the store is opened
//! again without the trigger.
#![cfg(all(feature = "test-anchor", feature = "sqlite"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, mock_attestation_root_der, FAMILY_KEY_ID,
};
use ciris_persist::federation::edition2::fold::FoldRecord;
use ciris_persist::federation::edition2::genesis::add_test_attestation_root;
use ciris_persist::federation::edition2::halt::{
    halt_in_force, put_accord_row, FAMILY_CONSTITUTIONAL,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::sign_row_statement;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

async fn open(address: &str) -> Engine {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xC7; 32], "halt-cut").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC7; 32]),
        "halt-cut".into(),
        Some(Arc::new(mldsa)),
        Some("halt-cut".into()),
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
        (t("invocation_id"), t("halt-cut")),
        (t("nonce"), Value::Bytes(vec![7; 32])),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    let (key, iss) = (s.holder_key(0), s.holder_identity_ref(0));
    let (sub, family) = (FAMILY_KEY_ID, FAMILY_CONSTITUTIONAL);
    sign_row_statement(&key, iss, sub, "scores", family, &Value::Map(m), vec![]).unwrap()
}

#[cfg(not(feature = "ceg-under-test"))] // the other store has no triggers
/// Offer the halt while writes to `table` fail. What is there after the next open: is the halt held, is it judged, is it
/// in force, and is it in force once the same halt is offered again.
async fn cut_at(table: Option<&str>) -> [bool; 4] {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("node.db");
    let address = format!("sqlite:///{}", path.display());
    let statement = halt();
    let row = RowId::of_statement(&statement).unwrap();
    {
        let engine = open(&address).await;
        let d = engine.federation_directory();
        let sql = rusqlite::Connection::open(&path).unwrap();
        if let Some(table) = table {
            let cut = format!(
                "CREATE TRIGGER cut BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'cut here'); END"
            );
            sql.execute_batch(&cut).unwrap();
        }
        let said = put_accord_row(d.as_ref(), &statement).await;
        match table {
            None => drop(said.expect("kept")),
            Some(_) => {
                let why = said.expect_err("the write has to fail").to_string();
                assert!(why.contains("cut here"), "{why}");
            }
        }
        sql.execute_batch("DROP TRIGGER IF EXISTS cut").unwrap();
    }
    let engine = open(&address).await;
    let d = engine.federation_directory();
    let d = d.as_ref();
    let in_force = || async {
        let h = halt_in_force(d, FAMILY_KEY_ID, chrono::Utc::now()).await;
        h.unwrap().is_some_and(|h| h.halt_row == Some(row))
    };
    let held = !d.edition2_voices(&row).await.unwrap().is_empty();
    let judged = d.fold_state(&row).await.unwrap().is_some();
    let after_the_open = in_force().await;
    put_accord_row(d, &statement).await.expect("offered again");
    [held, judged, after_the_open, in_force().await]
}

#[cfg(not(feature = "ceg-under-test"))]
#[tokio::test]
async fn a_cut_in_the_door_does_not_lose_the_halt() {
    let mut said = vec![];
    for table in [None, Some("ceg_fold_state"), Some("accord_active_halt")] {
        said.push((table, cut_at(table).await));
    }
    println!("held, judged, in force after the open, in force when offered again:\n{said:#?}");
    assert_eq!(said[0].1, [true; 4], "no cut");
    // an error of the record holds nothing up: the latch is written all the same, and the next open makes the record good
    assert_eq!(said[1].1, [true; 4], "a cut before it is judged");
    assert_eq!(said[2].1[..2], [true, true], "a cut before the latch");
    for (table, after) in said {
        assert!(after[3], "{table:?}: the halt is lost for good");
    }
}

/// The same state by the calls the door makes before the latch, for a store that has no triggers.
#[tokio::test]
async fn a_halt_held_and_judged_without_a_latch_stands() {
    let statement = halt();
    let row = RowId::of_statement(&statement).unwrap();
    let judged = {
        let engine = open("sqlite::memory:").await;
        let d = engine.federation_directory();
        put_accord_row(d.as_ref(), &statement).await.expect("kept");
        d.fold_state(&row).await.unwrap().expect("judged")
    };
    let engine = open("sqlite::memory:").await;
    let d = engine.federation_directory();
    let admitted = decode_statement(&statement).unwrap();
    assert!(d.put_edition2_statement(&admitted).await.unwrap());
    let record = FoldRecord {
        row_id: row,
        family: judged.family,
        tier: judged.tier,
        replicated: judged.replicated,
        plane: judged.plane,
        reads: [judged.slot.clone()].into(),
        slot: judged.slot,
        held: None,
    };
    d.put_fold_record(&record).await.unwrap();
    assert!(d.get_active_halt(FAMILY_KEY_ID).await.unwrap().is_none());
    let h = halt_in_force(d.as_ref(), FAMILY_KEY_ID, chrono::Utc::now()).await;
    let standing = h.unwrap().and_then(|h| h.halt_row);
    assert_eq!(standing, Some(row), "the halt is lost");
}
