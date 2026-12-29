//! A grant is a wrap, which this node keeps, and a signed row by which other nodes hear of it (`key_grant:content:v1`). When the
//! row is lost while the wrap is there, nothing signs it any more (CIRISPersist#1389, `design/ceg-store/step2/CUTS.md`), on SQLite.
//!
//! **These tests say what is so today, and not what should be.** Whoever mends it turns them round.
#![cfg(all(feature = "sqlite", not(feature = "ceg-under-test")))] // the other store has no triggers

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ciris_persist::ask::disclosures::Fetched;
use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable;
use ciris_persist::{Engine, Silence};
use ciris_verify_core::cde::Value;
use erase_scene::{add_device_with, person, Person};
use std::path::Path;

const M: &str = "sqlite::memory:";

fn row(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("a row")
}

/// The content keys of a node, made if it has none.
async fn kem_of(e: &Engine) -> (Vec<u8>, Vec<u8>) {
    let id = e.local_identity_aggregate(None, None).await.expect("keys");
    let of = |s: Option<String>| BASE64.decode(s.expect("a key")).expect("base64");
    (
        of(id.content_x25519_pubkey_b64),
        of(id.content_ml_kem_768_pubkey_b64),
    )
}

/// A person's note to themselves with a hidden text.
async fn note(p: &Person, at: u64) -> Vec<u8> {
    let t = |s: &str| Value::Text(s.to_owned());
    let dim = "chat:message:v1";
    let payload = sorted_map(vec![
        (t("dimension"), t(dim)),
        (t("author"), t(&p.pen.iss)),
        (t("asserted_at"), Value::Uint(at)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t("a hidden text"))])),
    ]);
    let family = family_of_dimension(dim).expect("a family");
    let (kid, iss) = (&p.pen.kid, &p.pen.iss);
    let clear = draft_row(kid, iss, iss, "scores", &family, &payload).expect("a draft");
    let blind = erasable::seal_draft(&clear, &["body.note"]).expect("sealed");
    let bare = p.engine.sign_draft(&blind.draft).await.expect("signed");
    erasable::with_disclosures(&bare, &blind.disclosures.disclosures).expect("presented")
}

async fn put(e: &Engine, statements: &[Vec<u8>]) {
    for st in statements {
        e.put_edition2_statement(st, None).await.expect("held");
    }
}

/// The rows that add `device` under `person`: the person's record, the device's, and two voices.
async fn added(p: &Person, device: &Person) -> Vec<Vec<u8>> {
    let scratch = person(0xE0, M).await.engine;
    put(&scratch, std::slice::from_ref(&p.record)).await;
    let (x, kem) = kem_of(&device.engine).await;
    add_device_with(&scratch, p, device, 600, true, None, Some((&x, &kem))).await;
    let dir = scratch.federation_directory();
    let all = dir.edition2_statements_since(None, 100).await;
    all.expect("the feed")
        .into_iter()
        .map(|s| s.bytes)
        .collect()
}

fn address(path: &Path) -> String {
    format!("sqlite:///{}", path.display())
}

/// How many wraps for this key the file has, and how many signed rows of a grant.
fn wraps_and_rows(path: &Path, key: &str) -> (i64, i64) {
    let sql = rusqlite::Connection::open(path).expect("the file");
    let wraps = "SELECT count(*) FROM federation_blob_key_grants WHERE recipient_key_id = ?1";
    let rows = "SELECT count(*) FROM ceg_statements WHERE family LIKE 'key_grant:%'";
    (
        sql.query_row(wraps, [key], |r| r.get(0)).expect("wraps"),
        sql.query_row(rows, [], |r| r.get(0)).expect("rows"),
    )
}

/// A second device is added to a node that holds a note. What is there after the door, and after the next start with all that a
/// host can do then; and whether the device gets the note.
async fn a_device_is_added(cut: bool) -> [(i64, i64); 2] {
    let folder = tempfile::tempdir().expect("a folder");
    let path = folder.path().join("node.db");
    let p = person(0xC1, &address(&path)).await;
    let d = person(0xC2, M).await;
    let rows = added(&p, &d).await;
    let shown = note(&p, 500).await;
    let (last, first) = rows.split_last().expect("rows");
    put(&p.engine, first).await;
    put(&p.engine, std::slice::from_ref(&shown)).await;
    assert_eq!(wraps_and_rows(&path, &d.pen.iss), (0, 0), "not added yet");
    let sql = rusqlite::Connection::open(&path).expect("the file");
    if cut {
        let trigger = "CREATE TRIGGER cut BEFORE INSERT ON ceg_statements WHEN NEW.family LIKE 'key_grant:%' \
                       BEGIN SELECT RAISE(ABORT, 'cut here'); END";
        sql.execute_batch(trigger).expect("a trigger");
    }
    put(&p.engine, std::slice::from_ref(last)).await;
    sql.execute_batch("DROP TRIGGER IF EXISTS cut")
        .expect("no trigger");
    drop((sql, p));
    let after_the_door = wraps_and_rows(&path, &d.pen.iss);

    let p = person(0xC1, &address(&path)).await;
    let own = [p.pen.iss.clone()].into();
    p.engine.set_local_device_keys(own).await.expect("the keys");
    let swept = p.engine.regrant_content(None).await.expect("the sweep");
    assert_eq!(swept.granted.len(), 0, "the sweep finds nothing to do");
    put(&p.engine, std::slice::from_ref(last)).await;
    let got = p.engine.fetch_disclosures(&d.pen.iss, &row(&shown)).await;
    assert!(
        matches!(got.expect("asked"), Fetched::Sealed(_)),
        "this node gives the device the note all the same"
    );
    [after_the_door, wraps_and_rows(&path, &d.pen.iss)]
}

#[tokio::test]
async fn a_cut_between_the_wrap_and_its_row_loses_the_row() {
    assert_eq!(a_device_is_added(false).await, [(1, 1), (1, 1)]);
    assert_eq!(a_device_is_added(true).await, [(1, 0), (1, 0)]);
}

/// A device (its node is the file) is on its person's list, is asked to leave, and gets a note while it waits for its person's
/// answer. The id of the request.
async fn asked_to_leave(path: &Path) -> RowId {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    let p = person(0xD1, M).await;
    let d = person(0xD2, &address(path)).await;
    let own = [d.pen.iss.clone()].into();
    d.engine.set_local_device_keys(own).await.expect("the keys");
    let rows = added(&p, &d).await;
    put(&d.engine, &rows).await;
    let cites: Vec<[u8; 32]> = rows[..3].iter().map(|r| row(r).0).collect();
    let ask = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &p.pen.iss,
        occurrence_key_id: &d.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: 3000,
        effective_at_ms: 3000,
        head: &row(&rows[3]).0,
        further_heads: &[],
        cites: &cites,
        trusted_through: &[],
        asserted_at_ms: 3000,
    };
    let ask = evict_device(&p.pen, &ask).expect("a request");
    let ask = p.engine.sign_draft(&ask).await.expect("signed");
    let request = row(&ask);
    put(&d.engine, &[ask, note(&p, 3500).await]).await;
    request
}

/// The person answers, on a node that is started on the file. What is there before and after it, and after the sweep.
async fn answered(path: &Path, request: &RowId) -> [(i64, i64); 2] {
    let d = person(0xD2, &address(path)).await;
    let me = d.pen.iss.clone();
    let own = [me.clone()].into();
    d.engine.set_local_device_keys(own).await.expect("the keys");
    let may = d.engine.may_sign_by_itself(&me).await.expect("asked");
    assert!(matches!(may, Silence::Silent { .. }), "it waits: {may:?}");
    let before = wraps_and_rows(path, &me);
    let said = d.engine.acknowledge_removal_request(request).await;
    said.expect("answered");
    let may = d.engine.may_sign_by_itself(&me).await.expect("asked");
    assert_eq!(may, Silence::Free, "it signs again");
    d.engine.regrant_content(None).await.expect("the sweep");
    [before, wraps_and_rows(path, &me)]
}

/// Where the first process, which is a run of this test program, finds its folder.
const FIRST_PROCESS: &str = "CIRIS_TEST_FIRST_PROCESS";

/// What is held back is in the memory of the process, so the process has to be another one after the start: here the first one is this
/// program run once more. No cut is needed.
#[tokio::test]
async fn a_start_before_the_answer_loses_what_was_held_back() {
    if let Some(folder) = std::env::var_os(FIRST_PROCESS) {
        let folder = Path::new(&folder);
        let request = asked_to_leave(&folder.join("node.db")).await;
        std::fs::write(folder.join("request"), request.0).expect("written");
        return;
    }
    // the same process: the row comes with the answer
    let folder = tempfile::tempdir().expect("a folder");
    let path = folder.path().join("node.db");
    let request = asked_to_leave(&path).await;
    assert_eq!(answered(&path, &request).await, [(1, 0), (1, 1)]);

    // another process: it never comes
    let folder = tempfile::tempdir().expect("a folder");
    let path = folder.path().join("node.db");
    let first = std::process::Command::new(std::env::current_exe().expect("this program"))
        .args([
            "--exact",
            "a_start_before_the_answer_loses_what_was_held_back",
        ])
        .env(FIRST_PROCESS, folder.path())
        .output()
        .expect("it runs");
    assert!(first.status.success(), "{first:?}");
    let request = std::fs::read(folder.path().join("request")).expect("the request");
    let request = RowId(request.try_into().expect("an id"));
    assert_eq!(answered(&path, &request).await, [(1, 0), (1, 0)]);
}
