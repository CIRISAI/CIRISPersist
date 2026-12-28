//! The frame of the CEG backend (CIRISPersist#1389, step 2): one statement goes in through an [`Engine`] opened by
//! its address and comes back byte for byte, also after a close and an open.
//!
//! The statements are Kernel's minted cases (`tests/vectors/kernel_cases/`), written as `tests/ask_rows.rs` does:
//! with the store-level write that the door ends in.
#![cfg(feature = "ceg")]

use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, Engine, EngineError};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

async fn open(address: &str) -> Result<Engine, EngineError> {
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "ceg-shell".into(),
        None,
        None,
    ));
    Engine::with_signer(signer, address).await
}

/// The first rows of the minted cases, as many as asked for, with the ids the cases say they have.
fn statements(n: usize) -> Vec<AdmittedRow> {
    let load = |name: &str| -> serde_json::Value {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/kernel_cases");
        serde_json::from_slice(&std::fs::read(format!("{folder}/{name}")).unwrap()).unwrap()
    };
    let index = load("keyview_minted.json");
    let pools: Vec<_> = index["pools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| load(f.as_str().unwrap()))
        .collect();
    let said = index["cases"][0]["statements"].as_array().unwrap();
    let rows: Vec<_> = said
        .iter()
        .take(n)
        .map(|s| {
            let key = s["statement"].as_str().unwrap();
            let bytes = pools.iter().find_map(|p| p[key].as_str()).unwrap();
            let row = decode_statement(&hex::decode(bytes).unwrap()).unwrap();
            assert_eq!(s["statement_id_hex"], hex::encode(row.statement_id));
            row
        })
        .collect();
    assert_eq!(rows.len(), n, "the case has too few statements");
    rows
}

#[tokio::test]
async fn a_statement_goes_in_and_comes_back_byte_for_byte() {
    let engine = open("ceg::memory:").await.unwrap();
    assert!(matches!(engine.backend(), BackendDispatch::Ceg(_)));
    let directory = engine.federation_directory();
    let rows = statements(2);
    let (held, other) = (&rows[0], &rows[1]);
    assert_ne!(held.statement_id, other.statement_id);

    let read = directory.edition2_statement(&held.statement_id).await;
    assert_eq!(read.unwrap(), None, "nothing is held yet");
    assert!(directory.put_edition2_statement(held).await.unwrap());
    let read = directory.edition2_statement(&held.statement_id).await;
    assert_eq!(read.unwrap().as_deref(), Some(&held.bytes[..]));
    let read = directory.edition2_statement(&other.statement_id).await;
    assert_eq!(read.unwrap(), None, "the other one was never put");

    let again = directory.put_edition2_statement(held).await;
    assert!(!again.unwrap(), "it is held already");
}

#[tokio::test]
async fn a_statement_is_there_after_a_close_and_an_open() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}/store", folder.path().display());
    let held = statements(1).remove(0);
    {
        let engine = open(&address).await.unwrap();
        let directory = engine.federation_directory();
        assert!(directory.put_edition2_statement(&held).await.unwrap());
        assert!(
            open(&address).await.is_err(),
            "one store, two that write to it"
        );
    }
    let engine = open(&address).await.unwrap();
    let directory = engine.federation_directory();
    let read = directory.edition2_statement(&held.statement_id).await;
    assert_eq!(read.unwrap().as_deref(), Some(&held.bytes[..]));
}

#[tokio::test]
async fn a_function_that_is_not_written_says_so_by_its_name() {
    let engine = open("ceg::memory:").await.unwrap();
    let said = engine.store_space().await.unwrap_err().to_string();
    assert!(said.contains("ceg: not yet: store_space"), "{said}");
}

/// Edge's doors for a file's bytes in steps (`src/engine/piece_doors.rs`) reach this backend too.
#[tokio::test]
async fn the_doors_for_edge_say_which_function_is_not_written() {
    let engine = open("ceg::memory:").await.unwrap();
    let row = statements(1).remove(0).row_id;
    let id = [7; 32];
    let answers = [
        (
            "begin_blob",
            engine
                .begin_blob(&row, &id, 9)
                .await
                .map(|_| ())
                .unwrap_err()
                .to_string(),
        ),
        (
            "blob_range",
            engine
                .blob_range(&id, 0, 9)
                .await
                .map(|_| ())
                .unwrap_err()
                .to_string(),
        ),
        ("blob", engine.blob(&id).await.unwrap_err().to_string()),
        (
            "has_blobs",
            engine.has_blobs(&[id]).await.unwrap_err().to_string(),
        ),
        (
            "cut_withdrawn_file_blob",
            engine
                .cut_withdrawn_file_blob(&row, "node")
                .await
                .unwrap_err()
                .to_string(),
        ),
    ];
    for (door, said) in answers {
        assert!(said.contains("ceg: not yet: "), "{door}: {said}");
    }
}
