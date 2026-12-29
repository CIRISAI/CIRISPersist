//! CIRISPersist#1389 (step 2) — two things that stopped at "not yet" on the new store and that no test took, on both stores.
//!
//! - **The slot of a blob**, as `fold::bytes_servable` reads it. No door leads there in v63.8.0, so the records are written
//!   by `hold_bytes` and `release_bytes`. This shows that both stores answer alike, and nothing about what a node does.
//! - **The symbols of a record that the host has sealed itself**, by the two doors of `Engine`.
#![cfg(feature = "sqlite")]

use std::collections::BTreeSet;
use std::sync::Arc;

use ciris_persist::federation::edition2::fold::{
    blob_slot, bytes_servable, hold_bytes, release_bytes,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::{BlobError, GroupDekRef};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;

async fn open(address: &str) -> Engine {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x64; 32]);
    let signer = LocalSigner::from_parts(key, "a node".into(), None, None);
    Engine::with_signer(Arc::new(signer), address)
        .await
        .unwrap()
}

/// Every answer of the slot after each record, in the order in which rows come and conclude.
async fn slots(address: &str) {
    let node = open(address).await;
    let dir = node.federation_directory();
    let dir = dir.as_ref();
    let (blob, other) = ([1; 32], [2; 32]);
    let (first, second) = (RowId([9; 32]), RowId([4; 32]));
    let hold = |row| {
        hold_bytes(
            dir,
            row,
            &blob,
            "waits_for_row",
            "a detail",
            BTreeSet::new(),
        )
    };
    let release = |row| release_bytes(dir, row, &blob, BTreeSet::new());

    // (rows concluded, one is held, may be served)
    let answers = || async {
        let slot = blob_slot(&blob);
        let rows = dir.fold_slot_rows(&slot).await.unwrap();
        let held = dir.fold_slot_held(&slot).await.unwrap();
        assert!(bytes_servable(dir, &other).await.unwrap(), "another blob");
        assert_eq!(dir.fold_slot_rows(&blob_slot(&other)).await.unwrap(), []);
        (rows, held, bytes_servable(dir, &blob).await.unwrap())
    };
    assert_eq!(answers().await, (vec![], false, true), "no row names it");
    hold(first).await.unwrap();
    assert_eq!(answers().await, (vec![], true, false), "its one row waits");
    hold(second).await.unwrap();
    assert_eq!(answers().await, (vec![], true, false));
    release(first).await.unwrap();
    assert_eq!(answers().await, (vec![first], true, true), "one concludes");
    release(second).await.unwrap();
    let both = vec![second, first];
    assert_eq!(answers().await, (both, false, true), "in order of the ids");
    hold(first).await.unwrap();
    hold(second).await.unwrap();
    assert_eq!(answers().await, (vec![], true, false), "held again");
}

async fn symbols(address: &str) {
    let (record, other) = ([5; 32], [6; 32]);
    let sealed: Vec<u8> = (0..70_000u32)
        .map(|n| (n.wrapping_mul(2_654_435_761) >> 9) as u8)
        .collect();
    let of = |epoch| GroupDekRef::new("a room that is not kept".into(), epoch);
    {
        let node = open(address).await;
        assert_eq!(node.get_scope_blob(record, 3).await.unwrap(), None);
        let put = node.put_scope_blob(record, 3, [1; 24], sealed.clone(), [2; 16], of(7));
        put.await.unwrap();
        // the first one stays
        let again = node.put_scope_blob(record, 3, [8; 24], vec![8], [8; 16], of(8));
        again.await.unwrap();
        let empty = node.put_scope_blob(record, u16::MAX, [3; 24], vec![], [4; 16], of(0));
        empty.await.unwrap();
        let refused = node.put_scope_blob(record, 4, [1; 24], vec![1], [2; 16], of(u64::MAX));
        assert!(matches!(refused.await, Err(BlobError::InvalidArgument(_))));
        assert_eq!(node.get_scope_blob(record, 4).await.unwrap(), None);
    }
    let node = open(address).await;
    let got = node.get_scope_blob(record, 3).await.unwrap().unwrap();
    assert_eq!((got.symbol_index, got.group_dek_epoch), (3, 7));
    assert_eq!((got.nonce, got.tag), ([1; 24], [2; 16]));
    assert!(got.ciphertext == sealed);
    let empty = node
        .get_scope_blob(record, u16::MAX)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((empty.ciphertext, empty.tag), (vec![], [4; 16]));
    assert_eq!(node.get_scope_blob(other, 3).await.unwrap(), None);
}

fn sqlite(folder: &tempfile::TempDir) -> String {
    format!("sqlite:///{}", folder.path().join("node.db").display())
}

#[tokio::test]
async fn slots_on_sqlite() {
    slots(&sqlite(&tempfile::tempdir().unwrap())).await;
}

#[tokio::test]
async fn symbols_on_sqlite() {
    let folder = tempfile::tempdir().unwrap();
    symbols(&sqlite(&folder)).await;
}

#[cfg(feature = "ceg")]
fn ceg(folder: &tempfile::TempDir) -> String {
    format!("ceg://{}", folder.path().join("store").display())
}

#[cfg(feature = "ceg")]
#[tokio::test]
async fn slots_on_the_new_store() {
    let folder = tempfile::tempdir().unwrap();
    slots(&ceg(&folder)).await;
}

#[cfg(feature = "ceg")]
#[tokio::test]
async fn symbols_on_the_new_store() {
    let folder = tempfile::tempdir().unwrap();
    symbols(&ceg(&folder)).await;
}

/// A record that cannot be read, or facts that are lost: the answer is an error and never "serve them".
#[cfg(feature = "ceg-under-test")]
#[tokio::test]
async fn a_slot_that_cannot_be_read_serves_nothing() {
    use ciris_persist::store::ceg::{for_tests, CegBackend};
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path().join("store");
    let blob = [1; 32];
    {
        let ceg = CegBackend::open(&store).await.unwrap();
        hold_bytes(
            &ceg,
            RowId([9; 32]),
            &blob,
            "waits",
            "the detail",
            BTreeSet::new(),
        )
        .await
        .unwrap();
        // so that it is not in the last commit
        release_bytes(&ceg, RowId([3; 32]), &[7; 32], BTreeSet::new())
            .await
            .unwrap();
        assert!(!bytes_servable(&ceg, &blob).await.unwrap());
    }
    let log = store.join("own-00000001");
    let whole = std::fs::read(&log).unwrap();
    let mut bad = whole.clone();
    let text = b"the detail";
    let at = bad.windows(text.len()).rposition(|w| w == text).unwrap();
    bad[at] ^= 1;
    std::fs::write(&log, bad).unwrap();
    {
        let ceg = CegBackend::open(&store).await.unwrap();
        assert!(ceg.for_tests().absence_is_sure(), "nothing is lost");
        let said = bytes_servable(&ceg, &blob).await.unwrap_err().to_string();
        assert!(said.contains("damaged"), "{said}");
    }
    std::fs::write(&log, whole).unwrap();
    for_tests::say_facts_were_lost(&store).unwrap();
    let ceg = CegBackend::open(&store).await.unwrap();
    assert!(!bytes_servable(&ceg, &blob).await.unwrap(), "it is there");
    assert_eq!(ceg.for_tests().may_have_lacked("fold_slot_held"), 0);
    assert!(bytes_servable(&ceg, &[2; 32]).await.unwrap());
    assert_eq!(ceg.for_tests().may_have_lacked("fold_slot_held"), 1);
}
