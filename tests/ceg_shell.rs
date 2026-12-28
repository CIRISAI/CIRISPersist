//! The frame of the CEG backend (CIRISPersist#1389, step 2): one statement goes in through an [`Engine`] opened by
//! its address and comes back byte for byte, also after a close and an open.
//!
//! The statements are Kernel's minted cases (`tests/vectors/kernel_cases/`), written as `tests/ask_rows.rs` does:
//! with the store-level write that the door ends in.
#![cfg(feature = "ceg")]

#[path = "common/on_disk.rs"]
mod on_disk;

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

/// Edge's doors for a file's bytes in steps (`src/engine/piece_doors.rs`) reach this backend too: on an empty store
/// each gives the answer it gives on SQLite, or names the function that is not written yet.
#[tokio::test]
async fn the_doors_for_edge_reach_this_backend() {
    use ciris_persist::engine::piece_doors::{Begun, NotKept};
    fn answered<T: std::fmt::Debug, E: std::fmt::Display>(
        door: &str,
        answer: Result<T, E>,
        right: impl Fn(&T) -> bool,
    ) {
        match answer {
            Ok(it) => assert!(right(&it), "{door}: {it:?}"),
            Err(e) => assert!(e.to_string().contains("ceg: not yet: "), "{door}: {e}"),
        }
    }
    let engine = open("ceg::memory:").await.unwrap();
    let row = statements(1).remove(0).row_id;
    let id = [7; 32];
    let begun = engine.begin_blob(&row, &id, 9).await;
    answered("begin_blob", begun, |b| {
        matches!(b, Begun::Refused(NotKept::NoFileRow))
    });
    let part = engine.blob_range(&id, 0, 9).await;
    answered("blob_range", part, Option::is_none);
    answered("blob", engine.blob(&id).await, Option::is_none);
    answered("has_blobs", engine.has_blobs(&[id]).await, |h| {
        h == &[false]
    });
    let cut = engine.cut_withdrawn_file_blob(&row, "node").await;
    answered("cut_withdrawn_file_blob", cut, |cut| !cut);
}

/// What tests may do below every door (`src/store/ceg/for_tests.rs`).
#[cfg(feature = "ceg-under-test")]
mod below_every_door {
    use super::*;
    use ciris_persist::store::ceg::{
        for_tests::{self, Counts},
        CegBackend,
    };

    fn ceg(engine: &Engine) -> &CegBackend {
        let BackendDispatch::Ceg(b) = engine.backend() else {
            panic!("not the CEG store")
        };
        b
    }

    #[tokio::test]
    async fn a_store_is_counted() {
        let engine = open("ceg::memory:").await.unwrap();
        let t = ceg(&engine).for_tests();
        // an engine puts rows of its own when it starts
        let new = t.counts().await.unwrap();
        let device = |c: &Counts| c.facts.get("DEVICE").copied().unwrap_or_default();
        let directory = engine.federation_directory();
        for row in statements(2) {
            assert!(directory.put_edition2_statement(&row).await.unwrap());
        }
        t.put_fact("DEVICE", b"a", b"1").await.unwrap();
        t.put_fact("DEVICE", b"b", b"2").await.unwrap();
        t.put_fact("DEVICE", b"b", b"3").await.unwrap();
        let counts = t.counts().await.unwrap();
        assert_eq!(counts.statements, new.statements + 2);
        assert_eq!((counts.erased, counts.pieces), (new.erased, new.pieces));
        assert_eq!(device(&counts), device(&new) + 2);
        assert_eq!(
            t.fact("DEVICE", b"b").await.unwrap().as_deref(),
            Some(&b"3"[..])
        );
        t.delete_fact("DEVICE", b"b").await.unwrap();
        assert_eq!(t.fact("DEVICE", b"b").await.unwrap(), None);
        t.put_piece(b"a piece").await.unwrap();
        let erased = t.erase_row(&statements(1)[0].row_id.0).await.unwrap();
        assert!(erased > 0);
        let after = t.counts().await.unwrap();
        assert_eq!(after.statements, counts.statements - erased);
        assert_eq!(after.erased, counts.erased + erased);
        assert_eq!(after.pieces, counts.pieces + 1);
        assert!(t.put_fact("NO SUCH SPACE", b"a", b"1").await.is_err());
    }

    /// The search that the tests of an erasure use (`tests/common/on_disk.rs`), on a store of this backend.
    #[tokio::test]
    async fn the_search_for_erased_text_looks_into_the_stores_folder() {
        let folder = tempfile::tempdir().unwrap();
        let address = format!("ceg://{}/node.db.ceg", folder.path().display());
        let engine = open(&address).await.unwrap();
        let directory = engine.federation_directory();
        let row = statements(1).remove(0);
        assert!(directory.put_edition2_statement(&row).await.unwrap());
        let marks = [row.bytes.clone()];
        assert_eq!(on_disk::found_on_disk(folder.path(), &marks).len(), 1);
        let t = ceg(&engine).for_tests();
        assert_eq!(t.erase_row(&row.row_id.0).await.unwrap(), 1);
        assert_eq!(on_disk::found_on_disk(folder.path(), &marks), vec![]);
        let nothing = tempfile::tempdir().unwrap();
        let empty = nothing.path().to_owned();
        let looked = std::panic::catch_unwind(|| on_disk::found_on_disk(&empty, &marks));
        assert!(looked.is_err(), "a search that looked into no file passed");
    }

    /// Facts that are lost make "there is none" unsure, and it stays so.
    #[tokio::test]
    async fn a_store_that_lost_facts_says_so_and_goes_on_saying_so() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join("store");
        let address = format!("ceg://{}", folder.display());
        let row = statements(1).remove(0);
        let (kept, lost) = ([0xA1; 32], [0xB2; 32]);
        for _ in 0..2 {
            let engine = open(&address).await.unwrap();
            let t = ceg(&engine).for_tests();
            assert!(t.absence_is_sure(), "nothing is lost");
            t.put_fact("DEVICE", &kept, b"1").await.unwrap();
            t.put_fact("DEVICE", &lost, b"2").await.unwrap();
            let directory = engine.federation_directory();
            directory.put_edition2_statement(&row).await.unwrap();
        }
        assert!(for_tests::lose_fact(&folder, &lost).unwrap() > 0);
        for again in ["the first open", "a later one"] {
            let engine = open(&address).await.unwrap();
            let t = ceg(&engine).for_tests();
            assert_eq!(t.fact("DEVICE", &lost).await.unwrap(), None, "{again}");
            assert!(t.fact("DEVICE", &kept).await.unwrap().is_some(), "{again}");
            assert!(!t.absence_is_sure(), "{again}: a fact was lost");
            let directory = engine.federation_directory();
            let held = directory.edition2_statement(&row.statement_id).await;
            assert!(held.unwrap().is_some(), "{again}: the statements stay");
        }
    }

    #[tokio::test]
    async fn a_damaged_statement_is_missing_and_the_others_are_not() {
        let folder = tempfile::tempdir().unwrap();
        let address = format!("ceg://{}/store", folder.path().display());
        let rows = statements(2);
        let (bad, good) = (rows[0].statement_id, rows[1].statement_id);
        {
            let engine = open(&address).await.unwrap();
            let directory = engine.federation_directory();
            let t = ceg(&engine).for_tests();
            assert!(t.damage_statement(&bad).await.is_err(), "it is not held");
            for row in &rows {
                assert!(directory.put_edition2_statement(row).await.unwrap());
            }
            t.damage_statement(&bad).await.unwrap();
            assert_eq!(directory.edition2_statement(&bad).await.unwrap(), None);
            assert!(directory.edition2_statement(&good).await.unwrap().is_some());
        }
        let engine = open(&address).await.unwrap();
        let directory = engine.federation_directory();
        assert_eq!(directory.edition2_statement(&bad).await.unwrap(), None);
        assert!(directory.edition2_statement(&good).await.unwrap().is_some());
        // it is taken again when it is put again
        assert!(directory.put_edition2_statement(&rows[0]).await.unwrap());
        assert_eq!(
            directory.edition2_statement(&bad).await.unwrap(),
            Some(rows[0].bytes.clone())
        );
    }
}
