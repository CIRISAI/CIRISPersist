//! What `Engine::put_edition2_statement` answers and keeps where a private note cannot be sealed. No record is lost here.
//!
//! The content key is recorded as the hardware's, and this machine has no such hardware: as after a node's file was moved to
//! another machine. SQLite; with `ceg-under-test` the address opens the other store, and the test ends at the start.
#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::federation::edition2::emit::{draft_row, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable;
use ciris_verify_core::cde::Value;
use erase_scene::*;

fn t(x: &str) -> Value {
    Value::Text(x.to_owned())
}

/// A private note with its words, as it is put, and its row's id.
async fn note(of: &Person, words: &str, at: u64) -> (Vec<u8>, RowId) {
    let payload = sorted_map(vec![
        (t("author"), t(&of.pen.iss)),
        (t("dimension"), t("chat:message:v1")),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("text"), t(words))])),
    ]);
    let (sealed, set) = erasable::seal(&payload, &["body.text"]).unwrap();
    let pen = &of.pen;
    let d = draft_row(&pen.kid, &pen.iss, &pen.iss, "scores", "chat:.", &sealed).unwrap();
    let bare = of.engine.sign_draft(&d).await.unwrap();
    let whole = erasable::with_disclosures(&bare, &set.disclosures).unwrap();
    (whole, RowId::of_statement(&bare).unwrap())
}

#[tokio::test]
async fn a_private_note_that_cannot_be_sealed() {
    let folder = tempfile::tempdir().unwrap();
    let address = format!("sqlite:///{}/node.db", folder.path().display());
    let b = person(0x91, &address).await;
    let own = b.engine.set_local_device_keys(Default::default()).await;
    own.unwrap();
    let Some(sqlite) = b.engine.sqlite_backend().cloned() else {
        return;
    };
    b.engine
        .put_edition2_statement(&b.record, None)
        .await
        .unwrap();
    let put = async |st: &[u8]| {
        let said = b.engine.put_edition2_statement(st, None).await;
        format!("{said:?}")
    };
    let reads = async |row: &RowId, words: &str| {
        let read = b.engine.row_payload_opened(row).await.unwrap();
        (read.is_some(), format!("{read:?}").contains(words))
    };

    // as it is when nothing is wrong
    let (whole, first) = note(&b, "THE FIRST WORDS", 2000).await;
    let said_well = put(&whole).await;
    assert_eq!(reads(&first, "THE FIRST WORDS").await, (true, true));

    let set = async |kind: &'static str, key: Option<String>| {
        let sql = "UPDATE federation_content_master SET key_kind = ?1, master_key_b64 = ?2";
        let changed = sqlite.write(move |c| c.execute(sql, rusqlite::params![kind, key]));
        assert_eq!(changed.await.unwrap(), 1);
    };
    let key: String = sqlite
        .read(|c| {
            let sql =
                "SELECT master_key_b64 FROM federation_content_master WHERE key_kind = 'software'";
            c.query_row(sql, [], |r| r.get(0))
        })
        .await
        .unwrap();
    set("hardware", None).await;

    let (whole, second) = note(&b, "THE SECOND WORDS", 3000).await;
    let said = put(&whole).await;
    println!("sealed:     {said_well}\nnot sealed: {said}");
    // the answer is that of a note that was kept whole, but for the row's id
    let without = |said: &str, row: &RowId| said.replace(&format!("{row:?}"), "the row");
    assert_eq!(without(&said, &second), without(&said_well, &first));
    // the row is there, and its words are in no file
    assert_eq!(reads(&second, "THE SECOND WORDS").await, (true, false));
    let on_disk = found_on_disk(folder.path(), &[b"THE SECOND WORDS".to_vec()]);
    assert!(on_disk.is_empty(), "{on_disk:?}");
    let given = b.engine.fetch_disclosures(&b.pen.iss, &second).await;
    assert!(!matches!(given, Ok(Fetched::Disclosed(_))), "{given:?}");

    // the key again: the words are not there by themselves, and they are kept when they are put once more
    set("software", Some(key)).await;
    assert_eq!(reads(&first, "THE FIRST WORDS").await, (true, true));
    assert_eq!(reads(&second, "THE SECOND WORDS").await, (true, false));
    put(&whole).await;
    assert_eq!(reads(&second, "THE SECOND WORDS").await, (true, true));
}
