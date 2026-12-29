//! Why a genesis write drops single voices BEFORE it puts the new ones (`design/ceg-store/step2/ROWS.md`, section 6;
//! CIRISPersist#1389). In a file of its own: it sets the process to the testing mode.
//!
//! With `ceg-under-test` the same door runs on the new backend, but for the order that is not taken there.
#![cfg(all(feature = "sqlite", feature = "test-anchor"))]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, later_v2, mock_attestation_root_der, TestCeremonyV2,
};
use ciris_persist::federation::edition2::genesis::{
    add_test_attestation_root, put_genesis_bundle, HELD_VOICES_PER_KEY,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

/// What is left of the write when the power goes. The put comes first in neither backend; what that would leave is made
/// by hand in SQLite's table.
const LEFT: &[&str] = &[
    "no cut",
    "dropped and not put",
    #[cfg(not(feature = "ceg-under-test"))]
    "put and not dropped",
];

/// Drop the one voice of this bundle below the door, as the first step of the write does.
#[cfg(not(feature = "ceg-under-test"))]
async fn drop_voice(_: &Engine, path: &std::path::Path, _: &RowId, voice: &[u8; 32]) {
    let sql = rusqlite::Connection::open(path).expect("open the file");
    let gone = sql.execute(
        "DELETE FROM ceg_statements WHERE statement_id = ?1",
        [&voice[..]],
    );
    assert_eq!(gone.expect("drop"), 1);
}

/// The same in the new store: the bundle has this one voice, so the row goes.
#[cfg(feature = "ceg-under-test")]
async fn drop_voice(engine: &Engine, _: &std::path::Path, object: &RowId, _: &[u8; 32]) {
    let ciris_persist::BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("the switch is on");
    };
    assert_eq!(
        ceg.for_tests().erase_row(&object.0).await.expect("erase"),
        1
    );
}

/// A fifth voice of a key over one predecessor replaces its oldest. The new backend erases that one in a commit of its
/// own and before the put, and a power cut can come between. The door plans anew when the same bundle is offered again:
/// here it does so on SQLite, from the store each order of the two would leave.
#[tokio::test(flavor = "multi_thread")]
async fn a_genesis_offered_again_is_finished_only_if_the_drop_came_first() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    add_test_attestation_root(mock_attestation_root_der());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xD9; 32], "rows-probe").expect("key");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xD9; 32]),
        "rows-probe".into(),
        Some(Arc::new(mldsa)),
        Some("rows-probe".into()),
    ));
    let offer = |c: &TestCeremonyV2| -> Vec<Vec<u8>> {
        let rows = c.rows_in_put_order().into_iter();
        let rows = rows.map(|r| r.statement.clone());
        rows.chain(c.voices.iter().cloned()).collect()
    };
    let bundles: Vec<TestCeremonyV2> = [13u8, 14, 15, 16, 17]
        .iter()
        .map(|seat| later_v2(bundle_v2(), &[1, 2, 3], &[11, 12, *seat], &[1]))
        .collect();
    let voice = |c: &TestCeremonyV2| statement_id_of(&c.voices[0]).expect("a statement");
    let (four, fifth) = bundles.split_at(HELD_VOICES_PER_KEY);
    // all of them state one instant, so the least id is the oldest
    let oldest = four.iter().map(voice).min().expect("four");

    let mut ends = vec![];
    for left in LEFT.iter().copied() {
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("p.db");
        let dsn = format!("sqlite:///{}", path.display());
        let open = || Engine::with_signer_test_genesis(signer.clone(), &dsn);
        let engine = open().await.expect("engine");
        for c in four {
            put_genesis_bundle(engine.federation_directory().as_ref(), &offer(c), None)
                .await
                .expect("four are held");
        }
        if left == "dropped and not put" {
            let of = four.iter().find(|c| voice(c) == oldest).expect("one");
            drop_voice(&engine, &path, &RowId(of.object_id), &oldest).await;
        }
        #[cfg(not(feature = "ceg-under-test"))]
        if left == "put and not dropped" {
            let sql = rusqlite::Connection::open(&path).expect("open the file");
            let copy =
                "CREATE TEMP TABLE kept AS SELECT * FROM ceg_statements WHERE statement_id = ?1";
            sql.execute(copy, [&oldest[..]]).expect("keep");
            put_genesis_bundle(
                engine.federation_directory().as_ref(),
                &offer(&fifth[0]),
                None,
            )
            .await
            .expect("the fifth");
            let back = sql.execute("INSERT INTO ceg_statements SELECT * FROM kept", []);
            assert_eq!(back.expect("bring back"), 1);
        }
        // after a cut the store is opened again
        drop(engine);
        let engine = open().await.expect("the engine again");
        let dir = engine.federation_directory();
        put_genesis_bundle(dir.as_ref(), &offer(&fifth[0]), None)
            .await
            .expect("the fifth, offered again");
        let mut held = BTreeSet::new();
        for c in &bundles {
            for v in dir
                .edition2_voices(&RowId(c.object_id))
                .await
                .expect("read")
            {
                held.insert(statement_id_of(&v).expect("a statement"));
            }
        }
        ends.push(held);
    }
    assert!(!ends[0].contains(&oldest) && ends[0].len() == HELD_VOICES_PER_KEY);
    assert_eq!(ends[1], ends[0], "the drop first: the same offer ends it");
    #[cfg(not(feature = "ceg-under-test"))]
    assert_eq!(
        ends[2].len(),
        HELD_VOICES_PER_KEY + 1,
        "the put first: one too many stays"
    );
}
