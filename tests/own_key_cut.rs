//! What a cut inside `Engine::register_self_federation_key` leaves of a node's own key (CIRISPersist#1389,
//! `design/ceg-store/step2/CUTS.md`), on SQLite.
//!
//! The door writes the key's record, and then the read model of the key. A trigger in the database lets the second write
//! fail, so the door stops there, as a killed process would. Then the store is opened again without the trigger.
#![cfg(all(feature = "sqlite", not(feature = "ceg-under-test")))] // the other store has no triggers

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use erase_scene::person;

/// Is the key known to the read model: after the door (or after the cut and an open), and after the door again?
async fn known(cut: bool) -> [bool; 2] {
    let folder = tempfile::tempdir().expect("a folder");
    let path = folder.path().join("node.db");
    let address = format!("sqlite:///{}", path.display());
    let p = person(0xF4, &address).await;
    let key = p.pen.iss.clone();
    let sql = rusqlite::Connection::open(&path).expect("open the file");
    if cut {
        let trigger = "CREATE TRIGGER cut BEFORE INSERT ON federation_keys BEGIN SELECT RAISE(ABORT, 'cut here'); END";
        sql.execute_batch(trigger).expect("a trigger");
    }
    let said = p
        .engine
        .register_self_federation_key("node", None, None)
        .await;
    assert_eq!(said.is_err(), cut, "{said:?}");
    sql.execute_batch("DROP TRIGGER IF EXISTS cut")
        .expect("no trigger");
    drop((sql, p));
    let p = person(0xF4, &address).await;
    let d = p.engine.federation_directory();
    let there = || async { d.lookup_public_key(&key).await.expect("asked").is_some() };
    let after_the_open = there().await;
    p.engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("again");
    let records = d
        .edition2_statements_about("key:record", &key)
        .await
        .expect("asked");
    assert_eq!(
        records.len(),
        1,
        "its record is held, with a cut or without"
    );
    [after_the_open, there().await]
}

/// The door asked again, as a host does at each start, finishes what the cut left. Without that it found the record held, said
/// "registered" and wrote nothing, and the key was unknown for good.
#[tokio::test]
async fn a_cut_between_the_record_and_the_read_model_is_finished_by_the_next_call() {
    assert_eq!(known(false).await, [true, true]);
    assert_eq!(known(true).await, [false, true]);
}
