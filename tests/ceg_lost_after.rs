//! When a store first finds that it lost facts, it notes how many statements there were then (CIRISPersist#1389,
//! `design/ceg-store/step2/ERASE.md`, section 8). The note is written once. The power goes behind every operation of the
//! open that writes it.
#![cfg(feature = "ceg-under-test")]

#[path = "common/door_cuts.rs"]
mod door_cuts;

use ceg_store::sim::SimFiles;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory as _;
use ciris_persist::store::ceg::CegBackend;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use door_cuts::*;
use std::sync::Arc;

const ME: &str = "urn:ietf:params:oauth:ckt:sha-256:me";

async fn put(ceg: &CegBackend, n: u64) -> RowId {
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[2; 32], &[3; 32]);
    let text = |s: &str| Value::Text(s.to_owned());
    let payload = Value::Map(vec![
        (text("asserted_at"), Value::Uint(1_000 + n)),
        (text("author"), text(ME)),
    ]);
    let bytes = sign_row_statement(&key, ME, ME, "scores", "chat:general", &payload, vec![]);
    let bytes = bytes.expect("signed");
    let row = decode_statement(&bytes).expect("decode");
    ceg.put_edition2_statement(&row).await.expect("put");
    row.row_id
}

/// What the store noted: the number of the newest statement at that time.
async fn note(ceg: &CegBackend) -> Option<u64> {
    let said = ceg.for_tests().fact("PURGE_NOTICES", b"lost").await;
    let said = said.expect("read")?;
    Some(u64::from_be_bytes(said.try_into().expect("eight bytes")))
}

async fn open(files: &SimFiles) -> CegBackend {
    let name = Named::new(files);
    CegBackend::open(name.0.clone()).await.expect("open")
}

#[tokio::test]
async fn the_note_is_written_once_whenever_the_power_goes() {
    let files = SimFiles::new().deletes_are_safe();
    let ceg = open(&files).await;
    for n in 0..3 {
        put(&ceg, n).await;
    }
    assert_eq!(note(&ceg).await, None, "nothing is lost");
    drop(ceg);
    let mut disk = files.disk();
    disk.0.insert("facts-lost".into(), Arc::new(vec![]));

    let files = SimFiles::from_disk(disk, true).deletes_are_safe();
    let ceg = open(&files).await;
    let newest = note(&ceg).await.expect("noted");
    let numbers = ceg.everything().expect("a look");
    let numbers = numbers.iter().filter(|l| l.starts_with("statement "));
    let numbers = numbers.map(|l| l.split(' ').nth(2).unwrap().parse::<u64>().unwrap());
    assert_eq!(numbers.max(), Some(newest));
    // as many as the open made
    let operations = files.record().len();
    drop(ceg);
    let mut cuts = 0;
    for state in states(&files, 0..=operations).await {
        cuts += state.disks;
        let files = SimFiles::from_disk(state.disk, false);
        let ceg = open(&files).await;
        assert_eq!(note(&ceg).await, Some(newest), "first at {}", state.first);
        put(&ceg, 9).await;
        drop(ceg);
        let ceg = open(&files).await;
        assert_eq!(note(&ceg).await, Some(newest), "a later open leaves it");
    }
    assert!(cuts > 12, "{cuts} disks");
}
