//! The halves that a cut leaves of the doors for bytes, on SQLite: the same ends as `ceg_last_cuts.rs` finds on the new store
//! (CIRISPersist#1389, `design/ceg-store/step2/CUTS.md`). A trigger lets one write fail, so the door stops there, as a killed process
//! would. Then the store is opened again without the trigger.
#![cfg(all(feature = "sqlite", not(feature = "ceg-under-test")))] // the other store has no triggers

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/file_scene.rs"]
mod file_scene;

use ciris_persist::engine::piece_doors::{Begun, NotKept, Received};
use ciris_persist::federation::edition2::emit::{draft_row, family_of_dimension, sorted_map};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use erase_scene::person;
use file_scene::{file, takedown};
use sha2::Digest as _;
use std::path::{Path, PathBuf};

const M: &str = "sqlite::memory:";

struct Store {
    _folder: tempfile::TempDir,
    path: PathBuf,
}

impl Store {
    fn new() -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let path = folder.path().join("node.db");
        Self {
            _folder: folder,
            path,
        }
    }

    async fn open(&self, seed: u8) -> Engine {
        let address = format!("sqlite:///{}", self.path.display());
        person(seed, &address).await.engine
    }

    /// From now on this write fails, until [`Self::mend`].
    fn cut_at(&self, write: &str) {
        let trigger = format!(
            "CREATE TRIGGER cut BEFORE INSERT ON {write} BEGIN SELECT RAISE(ABORT, 'cut here'); END"
        );
        sql(&self.path).execute_batch(&trigger).expect("a trigger");
    }

    fn mend(&self) {
        let sql = sql(&self.path);
        sql.execute_batch("DROP TRIGGER cut").expect("no trigger");
    }

    fn count(&self, table: &str) -> i64 {
        let ask = format!("SELECT count(*) FROM {table}");
        let n = sql(&self.path).query_row(&ask, [], |r| r.get(0));
        n.expect("a count")
    }
}

fn sql(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).expect("the file")
}

async fn put(e: &Engine, statements: &[Vec<u8>]) {
    for st in statements {
        e.put_edition2_statement(st, None).await.expect("held");
    }
}

/// The bytes come in steps. What the door says at the beginning, and whether it took them.
async fn take(e: &Engine, id: &RowId, blob: &[u8]) -> (&'static str, bool) {
    let sha: [u8; 32] = sha2::Sha256::digest(blob).into();
    match e
        .begin_blob(id, &sha, blob.len() as u64)
        .await
        .expect("asked")
    {
        Begun::Receiver(mut r) => {
            let _ = r.write(blob).await.expect("taken");
            // one that is refused for good is told, and is no error
            let end = r.finish().await;
            let kept = matches!(end, Ok(Received::File(_) | Received::Chunk(_)));
            ("send", kept)
        }
        Begun::Here(_) => ("here", true),
        other => panic!("{other:?}"),
    }
}

/// A whole file: the bytes are kept, and the note under which row they came is not. Asked again the door says "here", and notes it.
#[tokio::test]
async fn a_file_in_steps() {
    const BYTES: &str = "federation_blobs";
    const NOTE: &str = "local_blob_received";
    let a = person(0xF1, M).await;
    let bytes = b"THE-FILE ".repeat(2000);
    let f = file(&a, &bytes, false).await;
    let store = Store::new();
    let e = store.open(0xF3).await;
    put(&e, &f.known).await;
    store.cut_at(NOTE);
    assert_eq!(take(&e, &f.id, &bytes).await, ("send", false));
    drop(e);
    store.mend();
    assert_eq!((store.count(BYTES), store.count(NOTE)), (1, 0));
    let e = store.open(0xF3).await;
    assert_eq!((store.count(BYTES), store.count(NOTE)), (1, 0), "a start");
    assert_eq!(take(&e, &f.id, &bytes).await, ("here", true));
    assert_eq!((store.count(BYTES), store.count(NOTE)), (1, 1));
}

/// A chunk that the file has at two places: it is kept at the first and not at the second. Asked again the door takes it once more.
#[tokio::test]
async fn a_chunk_in_steps() {
    const PLACES: &str = "federation_stream_chunks";
    let a = person(0xF1, M).await;
    let one: Vec<u8> = (0..5_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let f = file(&a, &[one.clone(), one].concat(), true).await;
    let chunk = f.plan.chunks[0].to_vec();
    let store = Store::new();
    let e = store.open(0xF3).await;
    put(&e, &f.known).await;
    let manifest = e.put_file_manifest(&f.id, &f.plan.manifest, &f.sth).await;
    manifest.expect("kept");
    store.cut_at(&format!("{PLACES} WHEN NEW.seq = 1"));
    assert_eq!(take(&e, &f.id, &chunk).await, ("send", false));
    drop(e);
    store.mend();
    assert_eq!(store.count(PLACES), 1);
    let e = store.open(0xF3).await;
    assert_eq!(store.count(PLACES), 1, "a start");
    assert_eq!(take(&e, &f.id, &chunk).await, ("send", true));
    assert_eq!(store.count(PLACES), 2);
    assert_eq!(take(&e, &f.id, &chunk).await, ("here", true));
}

/// A person's own words are sealed under a key that is drawn for them. After a cut before the key is written down nobody can open
/// what lies there, and asked again the door seals them anew. **The first ones stay, and a withdrawal of the row leaves them.**
#[tokio::test]
async fn sealed_words_whose_key_was_never_kept() {
    const BYTES: &str = "federation_blobs";
    let p = person(0xC1, M).await;
    let t = |s: &str| Value::Text(s.to_owned());
    let dim = "chat:message:v1";
    let payload = sorted_map(vec![
        (t("dimension"), t(dim)),
        (t("author"), t(&p.pen.iss)),
        (t("asserted_at"), Value::Uint(500)),
        (t("cohort_scope"), t("self")),
        (t("body"), Value::Map(vec![(t("note"), t("a hidden text"))])),
    ]);
    let family = family_of_dimension(dim).expect("a family");
    let (kid, iss) = (&p.pen.kid, &p.pen.iss);
    let clear = draft_row(kid, iss, iss, "scores", &family, &payload).expect("a draft");
    let blind = erasable::seal_draft(&clear, &["body.note"]).expect("sealed");
    let bare = p.engine.sign_draft(&blind.draft).await.expect("signed");
    let row = RowId::of_statement(&bare).expect("a row");
    let set = &blind.disclosures;
    let withdrawal = ciris_persist::ask::produce::claim_withdraw(&p.pen, &bare, None, 5000);
    let withdrawal = p.engine.sign_draft(&withdrawal.expect("a draft")).await;

    let store = Store::new();
    let e = store.open(0xF3).await;
    put(&e, &[p.record.clone(), bare]).await;
    store.cut_at("disclosure_seals");
    assert!(e.put_disclosures(iss, &row, set).await.is_err());
    drop(e);
    store.mend();
    assert_eq!(store.count(BYTES), 1);
    let e = store.open(0xF3).await;
    // a host's node, and no device of the person: it keeps no copy after a withdrawal
    let keys = e.set_local_device_keys(Default::default()).await;
    keys.expect("the keys");
    e.put_disclosures(iss, &row, set).await.expect("kept");
    let shown = e.row_payload_opened(&row).await.expect("asked");
    assert!(format!("{shown:?}").contains("a hidden text"));
    assert_eq!(
        store.count(BYTES),
        2,
        "the first ones, and those with a key"
    );
    put(&e, &[withdrawal.expect("signed")]).await;
    let shown = e.row_payload_opened(&row).await.expect("asked");
    assert!(!format!("{shown:?}").contains("a hidden text"));
    assert_eq!(
        store.count(BYTES),
        1,
        "the withdrawal took those with a key"
    );
}

/// The row is withdrawn while its bytes come. The end of the door stores them, sees the withdrawal and deletes them; where the
/// delete fails they stay, no peer is given them, and they go when the host says its keys.
#[tokio::test]
async fn a_withdrawal_while_the_bytes_come() {
    use ciris_persist::ask::blobs::{may_serve, MayServe};
    let a = person(0xF1, M).await;
    let bytes = b"THE-FILE ".repeat(2000);
    let f = file(&a, &bytes, false).await;
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let store = Store::new();
    let e = store.open(0xF3).await;
    put(&e, &f.known).await;
    // else the withdrawal waits for the keys, and the end of the door keeps the bytes
    let keys = e.set_local_device_keys(Default::default()).await;
    keys.expect("the keys");
    let begun = e.begin_blob(&f.id, &sha, bytes.len() as u64).await;
    let Begun::Receiver(mut r) = begun.expect("asked") else {
        panic!("not here yet");
    };
    let _ = r.write(&bytes).await.expect("taken");
    let trigger = "CREATE TRIGGER cut BEFORE DELETE ON federation_blobs BEGIN SELECT RAISE(ABORT, 'cut here'); END";
    sql(&store.path).execute_batch(trigger).expect("a trigger");
    put(&e, std::slice::from_ref(&f.withdrawn)).await;
    assert!(r.finish().await.is_err());
    drop(e);
    store.mend();
    let e = store.open(0xF3).await;
    assert_eq!(store.count("federation_blobs"), 1, "it was stored");
    let dir = e.federation_directory();
    let may = may_serve(dir.as_ref(), &a.pen.iss, &f.id, &sha).await;
    assert_eq!(may.expect("asked"), MayServe::No);
    let keys = e.set_local_device_keys(Default::default()).await;
    keys.expect("the keys");
    assert_eq!(store.count("federation_blobs"), 0);
}

/// The bytes are taken down while they come: the end of the door stores nothing, and after a start they are refused again.
#[tokio::test]
async fn a_takedown_while_the_bytes_come() {
    let a = person(0xF1, M).await;
    let bytes = b"THE-FILE ".repeat(2000);
    let f = takedown(&a, &bytes).await;
    let sha: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    let store = Store::new();
    let e = store.open(0xF3).await;
    put(&e, &f.known).await;
    let begun = e.begin_blob(&f.id, &sha, bytes.len() as u64).await;
    let Begun::Receiver(mut r) = begun.expect("asked") else {
        panic!("not here yet");
    };
    let _ = r.write(&bytes).await.expect("taken");
    // the header and the tombstone are written, and the end of the purge is not
    let trigger = "CREATE TRIGGER cut BEFORE UPDATE ON purge_executions BEGIN SELECT RAISE(ABORT, 'cut here'); END";
    sql(&store.path).execute_batch(trigger).expect("a trigger");
    assert!(e.takedown_tombstone(&f.act).await.is_err());
    let end = r.finish().await.expect("it says why");
    assert_eq!(end, Received::NotKept(NotKept::TakenDown));
    drop(e);
    store.mend();
    let e = store.open(0xF3).await;
    assert_eq!(store.count("federation_blobs"), 0);
    assert!(e.file_bytes(&sha).await.expect("asked").is_none());
    assert_eq!(take(&e, &f.id, &bytes).await, ("send", false));
    assert_eq!(store.count("federation_blobs"), 0);
}
