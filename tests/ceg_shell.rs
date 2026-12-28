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

/// The rows of the minted cases, as many as asked for.
fn statements(n: usize) -> Vec<AdmittedRow> {
    fn hex_strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) if s.len() > 200 => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|v| hex_strings(v, out)),
            serde_json::Value::Object(o) => o.values().for_each(|v| hex_strings(v, out)),
            _ => {}
        }
    }
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/kernel_cases/keyview_minted.json"
    );
    let json = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let mut texts = vec![];
    hex_strings(&json, &mut texts);
    let rows: Vec<_> = texts
        .iter()
        .filter_map(|t| decode_statement(&hex::decode(t).ok()?).ok())
        .take(n)
        .collect();
    assert_eq!(rows.len(), n, "the minted cases have too few statements");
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
