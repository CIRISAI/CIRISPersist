//! Moving an SQLite store over (CIRISPersist#1389, step 4): which store is in use, the copy, the mark, the emptying, and a kill at every step.
#![cfg(all(feature = "ceg-under-test", feature = "host"))]

use ceg_store::sim::{Disk, Rng, SimFiles};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::with_receipts;
use ciris_persist::federation::edition2::store::put_row_sqlite;
use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use ciris_persist::federation::{BlobStorage, FederationDirectory};
use ciris_persist::store::ceg::on_sim::{put_disk, take_disk};
use ciris_persist::store::moving::look::{look, Stop};
use ciris_persist::store::moving::over::{
    at_each_point, before_it_is_used, folder_of, move_store, rehearse, At, Broken, How, Kind,
    OldFile, Outcome, Refused,
};
use ciris_persist::store::moving::tables::Class;
use ciris_persist::store::{
    ceg::{CegBackend, Signal},
    sqlite::SqliteBackend,
    Backend, HostStoreProfile,
};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use rusqlite::Connection;
use sha2::{Digest as _, Sha256};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

/// Is in the bytes of each statement.
const WORD: &[u8] = b"SOMEBODYS-WORDS";
/// Three batches, the last one not full.
const ROWS: u64 = 600;
/// Two of statements and two of facts, for the tests that move a store at each step or time.
const FEW_ROWS: u64 = 300;

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn receipt(n: u8) -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![n])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(vec![0xa0]),
            Value::Map(vec![(Value::int(396), vdp)]),
            Value::Null,
            Value::Bytes(vec![n; 64]),
        ])),
    ))
}

/// Statement `n` by one of three keys, which names the one before it.
fn statement(n: u64, before: Option<RowId>) -> Vec<u8> {
    let family = ["chat:a", "chat:b"][n as usize % 2];
    let before = before.map(|b| Value::Map(vec![(t("target"), row_ref(&b.0))]));
    statement_in(family, n, before.map(|refs| ("refs", refs)))
}

/// The same in this family, with one member more.
fn statement_in(family: &str, n: u64, more: Option<(&str, Value)>) -> Vec<u8> {
    let k = (n % 3) as u8;
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[k + 1; 32], &[k + 9; 32]);
    let mut p = vec![
        (t("asserted_at"), Value::Uint(1_000 + n)),
        (t("author"), t("me")),
        (t("words"), Value::Bytes(WORD.repeat(8))),
    ];
    p.extend(more.map(|(member, value)| (t(member), value)));
    let sub = format!("sub-{}", n % 7);
    sign_row_statement(&key, "me", &sub, "scores", family, &Value::Map(p), vec![]).expect("sign")
}

async fn empty_store(home: &Path) -> PathBuf {
    let path = home.join("old.db");
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    b.run_migrations().await.expect("migrate");
    path
}

/// A store of [`ROWS`] statements, some with receipts that came later, and one dropped.
async fn old_store(home: &Path) -> PathBuf {
    old_store_of(home, ROWS).await
}

async fn old_store_of(home: &Path, rows: u64) -> PathBuf {
    std::fs::create_dir_all(home).expect("a folder");
    let path = empty_store(home).await;
    let mut ids: Vec<RowId> = vec![];
    {
        let mut c = Connection::open(&path).expect("open");
        let tx = c.transaction().expect("begin");
        for n in 0..rows {
            let row = decode_statement(&statement(n, ids.last().copied())).expect("decode");
            assert!(put_row_sqlite(&tx, &row).expect("put"));
            ids.push(row.row_id);
        }
        for table in ["ceg_statements", "ceg_row_names"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE row_id = ?1"),
                [&ids[77.min(rows as usize / 2)].0[..]],
            )
            .expect("drop");
        }
        tx.commit().expect("commit");
    }
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    for n in [3, 200.min(rows as usize - 2), rows as usize - 1] {
        let held = b.edition2_voices(&ids[n]).await.expect("voices").remove(0);
        let more = with_receipts(&held, &[receipt(n as u8)]).expect("receipts");
        let row = decode_statement(&more).expect("decode");
        assert!(!b.put_edition2_statement(&row).await.expect("merge"));
    }
    drop(b);
    put_facts(&path, rows).await;
    path
}

fn word() -> String {
    String::from_utf8(WORD.to_vec()).expect("a text")
}

fn hx(n: u64) -> String {
    hex::encode(id(n))
}

fn id(n: u64) -> [u8; 32] {
    let mut id = [7; 32];
    id[24..].copy_from_slice(&n.to_be_bytes());
    id
}

fn blob(n: u64) -> Vec<u8> {
    [&WORD.repeat(300)[..], &n.to_be_bytes()].concat()
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// So many blobs and purges a store of so many statements has.
fn some(rows: u64) -> u64 {
    rows / 50 + 1
}

/// What this device knows beside the statements, with the word in it wherever a text can be: blobs, purges with a tombstone each, a peer, a halt; and answers
/// to removal requests, so many that they are more than one batch.
async fn put_facts(path: &Path, rows: u64) {
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    let now = chrono::Utc::now();
    for n in 0..some(rows) {
        let purge = PurgeExecution {
            notice_id: hx(n),
            selection_digest: hx(1_000),
            claimant_key_id: "claimant".into(),
            legal_basis: "own_copy".into(),
            record_count: 1,
            notice_jcs: format!("{{\"words\":\"{}\"}}", word()),
            cosignatures_json: "[]".into(),
            executed_by: "node".into(),
            origin: "local".into(),
            executed_at: now,
            admitted_at: now,
            finalized_at: Some(now),
        };
        let tombstone = PurgeTombstone {
            notice_id: hx(n),
            ordinal: 0,
            plane: PurgePlane::Attestation,
            record_ref: hx(2_000 + n),
            derived_from: None,
        };
        b.put_erasure_execution(&purge, &[tombstone])
            .await
            .expect("a purge");
    }
    b.record_announced_peer("peer", "key", None, Some(&word()), now)
        .await
        .expect("a peer");
    let latch = format!("{{\"words\":\"{}\"}}", word());
    b.set_active_halt("accord", "halt", Some(&latch))
        .await
        .expect("a halt");
    drop(b);
    let mut c = Connection::open(path).expect("open");
    let tx = c.transaction().expect("begin");
    for n in 0..some(rows) {
        let bytes = blob(n);
        let held = "INSERT INTO federation_blobs (sha256, storage_kind, bytes_inline, size_bytes, media_type, author_key_id) \
                    VALUES (?1, 'inline', ?2, ?3, 'text/plain', ?4)";
        let of = (&sha(&bytes)[..], &bytes, bytes.len() as i64, word());
        tx.execute(held, of).expect("a blob");
    }
    let elsewhere = "INSERT INTO federation_blobs (sha256, storage_kind, external_ref, size_bytes) VALUES (?1, 's3', ?2, 9)";
    tx.execute(elsewhere, (&id(3_000)[..], word()))
        .expect("a blob");
    let acks = "INSERT INTO local_removal_acks SELECT DISTINCT row_id, 5 FROM ceg_statements";
    assert_eq!(tx.execute(acks, []).expect("answers"), rows as usize - 1);
    tx.commit().expect("commit");
}

/// What a store answers about those.
async fn of_facts<D: FederationDirectory + BlobStorage>(d: &D) -> Vec<String> {
    let mut out = vec![
        format!("{:?}", d.list_purge_executions_since(None, 1_000).await),
        format!("{:?}", d.list_announced_peers().await),
        format!("{:?}", d.get_active_halt("accord").await),
        format!("{:?}", d.get_halt_latch("accord").await),
        format!("{:?}", d.blob_head(&id(3_000)).await),
    ];
    for n in 0..=some(ROWS) {
        let sha = sha(&blob(n));
        out.push(format!("{:?}", d.purge_tombstones_of(&hx(n)).await));
        let record = hx(2_000 + n);
        out.push(format!(
            "{:?}",
            d.purge_tombstoned("attestation", &record).await
        ));
        out.push(format!("{:?}", d.blob_head(&sha).await));
        out.push(format!("{:?}", d.get_blob(&sha).await));
    }
    assert!(out.iter().all(|a| a.starts_with("Ok")), "{out:?}");
    out
}

/// What a store answers: the feed with its cursors, each row by several ways, and what was put beside them.
async fn answers<D: FederationDirectory + BlobStorage>(d: &D) -> Vec<String> {
    let mut out = of_facts(d).await;
    let mut after = None;
    loop {
        let page = d
            .edition2_statements_since(after.as_ref(), 97)
            .await
            .expect("feed");
        let Some(last) = page.last() else { break };
        after = Some(last.cursor);
        for s in &page {
            let row = decode_statement(&s.bytes).expect("decode").row_id;
            out.push(format!(
                "{:?} {} {:?} {:?}",
                s.cursor,
                hex::encode(&s.bytes),
                d.edition2_first_held_each(&row).await.expect("held"),
                d.edition2_rows_naming(&row, "target").await.expect("names"),
            ));
        }
    }
    for n in 0..7 {
        let sub = RowSelector::Sub(format!("sub-{n}"));
        out.push(format!(
            "{:?}",
            d.edition2_rows_where(&sub).await.expect("where")
        ));
    }
    out.push(format!(
        "{:?}",
        d.edition2_rows_of_family("chat:a").await.expect("family")
    ));
    out
}

async fn of_old(path: &Path) -> Vec<String> {
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("the old store opens");
    b.run_migrations().await.expect("migrations");
    answers(&b).await
}

/// The same of a copy of the file, in a folder of its own: an open of the old store itself wipes what is there of a move.
async fn of_old_as_it_lies(path: &Path) -> Vec<String> {
    let home = tempfile::tempdir().expect("tempdir");
    let there = home.path().join("old.db");
    for end in ["", "-wal"] {
        let from = format!("{}{end}", path.display());
        if Path::new(&from).exists() {
            std::fs::copy(from, format!("{}{end}", there.display())).expect("copy");
        }
    }
    of_old(&there).await
}

async fn of_new(path: &Path) -> Vec<String> {
    answers(
        &CegBackend::open(folder_of(path))
            .await
            .expect("the new store opens"),
    )
    .await
}

fn go(_: At) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn moves(path: &Path) -> Result<Outcome, Refused> {
    move_store(path, &How::default(), &mut go)
}

/// The same, and whether it began again with what was done already: what a move tells only rises, unless it threw the copy away.
fn moves_on(path: &Path) -> (Result<Outcome, Refused>, bool) {
    let (mut last, mut again) = ((0, 0), false);
    let done = move_store(path, &How::default(), &mut |at| {
        let now = match at {
            At::Beginning | At::Looking => (0, 0),
            At::Statements(n, _) => (1, n),
            At::Facts(n, _) => (2, n),
            At::Asked(n) => (3, n),
            At::Compared(n, _) => (4, n),
            At::Emptying => (5, 0),
        };
        again |= now < last;
        last = now;
        ControlFlow::Continue(())
    });
    (done, again)
}

fn in_use(path: &Path, old: OldFile) -> Outcome {
    let folder = folder_of(path);
    Outcome::New { folder, old }
}

/// What the start says that moves it: all is in the old file still.
fn moved(path: &Path) -> Outcome {
    in_use(path, OldFile::Whole)
}

/// What the next one says, and every one after it.
fn emptied(path: &Path) -> Outcome {
    in_use(path, OldFile::Empty)
}

/// The next start: it reads all of the new store and empties the old file.
fn starts_again(path: &Path) {
    assert_eq!(moves(path).expect("it is in use"), emptied(path));
    is_emptied(path);
}

/// The names of all files in this folder and those in it.
fn files_in(folder: &Path) -> Vec<String> {
    let mut names = vec![];
    for e in std::fs::read_dir(folder).expect("list") {
        let e = e.expect("entry");
        if e.path().is_dir() {
            names.extend(files_in(&e.path()));
        } else {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    names
}

fn is_in(folder: &Path, word: &[u8]) -> bool {
    std::fs::read_dir(folder).expect("list").any(|e| {
        let p = e.expect("entry").path();
        if p.is_dir() {
            is_in(&p, word)
        } else {
            let bytes = std::fs::read(p).expect("read");
            bytes.windows(word.len()).any(|w| w == word)
        }
    })
}

/// No text is in the old file or beside it.
fn is_emptied(path: &Path) {
    for end in ["", "-wal", "-shm"] {
        let file = PathBuf::from(format!("{}{end}", path.display()));
        let bytes = std::fs::read(&file).unwrap_or_default();
        if let Some(at) = bytes.windows(WORD.len()).position(|w| w == WORD) {
            if let Ok(keep) = std::env::var("CIRIS_MOVE_KEEP") {
                std::fs::write(keep, &bytes).expect("keep");
            }
            panic!("a text is in {file:?} at {at} of {}", bytes.len());
        }
    }
    assert!(std::fs::metadata(path).expect("it is there").len() < 3_000_000);
}

/// SQLite only cuts its write-ahead file, and what was in it stays on the disk. So the file must be nothing but zeros just before. How often it was.
fn the_wal_is_zeros_before_it_is_cut(path: &Path) -> Arc<AtomicUsize> {
    let (times, wal) = (
        Arc::new(AtomicUsize::new(0)),
        format!("{}-wal", path.display()),
    );
    let seen = times.clone();
    at_each_point(move |name| {
        if name == "the write-ahead file is zeros" {
            let bytes = std::fs::read(&wal).expect("read");
            assert!(!bytes.is_empty() && bytes.iter().all(|b| *b == 0));
            seen.fetch_add(1, Relaxed);
        }
    });
    times
}

/// A store as a killed node leaves it: the newest statement is in the write-ahead file, and a reader left the other file. The look names both, and a
/// rehearsal writes over them and changes no answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_rehearsal_writes_over_what_stands_beside_the_old_store() {
    beside_the_old_store(false).await;
}

/// The host's path can be a link to the file. SQLite keeps the two files beside the file and not beside the link.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_rehearsal_writes_over_what_stands_beside_the_file_of_a_link() {
    beside_the_old_store(true).await;
}

async fn beside_the_old_store(is_a_link: bool) {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let killed = home.path().join("killed.db");
    let beside = |end: &str| PathBuf::from(format!("{}{end}", killed.display()));
    let before = {
        let node = SqliteBackend::open(path.display().to_string())
            .await
            .expect("open");
        let one = decode_statement(&statement(ROWS + 1, None)).expect("decode");
        assert!(node.put_edition2_statement(&one).await.expect("put"));
        for end in ["", "-wal"] {
            std::fs::copy(format!("{}{end}", path.display()), beside(end)).expect("copy");
        }
        answers(&node).await
    };
    std::fs::write(beside("-shm"), WORD.repeat(3000)).expect("write");
    let wal = std::fs::read(beside("-wal")).expect("read");
    assert!(wal.windows(WORD.len()).any(|w| w == WORD));
    let zeros = the_wal_is_zeros_before_it_is_cut(&killed);
    let mut killed = killed.clone();
    if is_a_link {
        let elsewhere = home.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("a folder");
        let link = elsewhere.join("link.db");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&killed, &link).expect("a link");
        killed = link;
    }
    let l = look(&killed).expect("look");
    assert_eq!(l.beside_bytes, [wal.len() as u64, 45_000]);
    assert!(l.to_string().contains("beside it -shm, 45000 bytes"), "{l}");
    let how = How {
        rehearse: true,
        ..How::default()
    };
    let done = move_store(&killed, &how, &mut go).expect("rehearsed");
    at_each_point(|_| ());
    assert!(matches!(
        done,
        Outcome::Rehearsed {
            wiped_for_good: true,
            ..
        }
    ));
    assert_eq!(zeros.load(Relaxed), 1);
    assert!(!beside("-shm").exists());
    assert_eq!(std::fs::metadata(beside("-wal")).map_or(0, |m| m.len()), 0);
    let l = look(&killed).expect("look");
    assert_eq!((l.beside_bytes, l.stops), ([0, 0], vec![]));
    assert_eq!(of_old(&killed).await, before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_moved_store_answers_as_before_and_the_old_file_is_empty() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    assert!(before.len() > ROWS as usize);
    assert!(is_in(home.path(), WORD));
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    // all of it is in the old file until the next start
    let old = std::fs::read(&path).expect("read");
    assert!(old.windows(WORD.len()).any(|w| w == WORD));
    let (zeros, mut at) = (the_wal_is_zeros_before_it_is_cut(&path), vec![]);
    let next = move_store(&path, &How::default(), &mut |now| {
        at.push(now);
        ControlFlow::Continue(())
    });
    at_each_point(|_| ());
    assert_eq!(next.expect("it is in use"), emptied(&path));
    assert_eq!(at, [At::Looking, At::Emptying]);
    // each step of the emptying that writes
    assert!(zeros.load(Relaxed) > 10);
    is_emptied(&path);
    assert_eq!(of_new(&path).await, before);
    // a reader after a power cut can leave a piece of its memory there
    let shm = PathBuf::from(format!("{}-shm", path.display()));
    std::fs::write(&shm, WORD.repeat(3000)).expect("write");
    // it is said again, and changes nothing
    assert_eq!(moves(&path).expect("moved"), emptied(&path));
    assert_eq!(of_new(&path).await, before);
    assert!(!shm.exists(), "it is still there");
    // the release that it follows, which knows nothing of a move, does not take the old file for a new node. It reads the line of the mark as one of its migrations
    let elsewhere = tempfile::tempdir().expect("tempdir");
    let alone = elsewhere.path().join("old.db");
    std::fs::copy(&path, &alone).expect("copy");
    let old = SqliteBackend::open(alone.display().to_string())
        .await
        .expect("open");
    let said = old.run_migrations().await.expect_err("refused").to_string();
    assert!(said.contains("moved_to_the_ceg_store"), "{said}");
    drop(old);
    // and without the old file the new store is in use
    std::fs::remove_file(&path).expect("remove");
    assert_eq!(moves(&path).expect("moved"), emptied(&path));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rehearsal_leaves_everything_as_it_was() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    match rehearse(&path, &mut go).expect("rehearsed") {
        Outcome::Rehearsed {
            statements,
            rows,
            look,
            without,
            wiped_for_good,
        } => {
            assert_eq!(without, []);
            assert!(wiped_for_good);
            assert_eq!(statements, ROWS - 1);
            // a purge has its header and its tombstone, and one blob is kept elsewhere; each kind that has a newest one says it once
            let facts: u64 = look
                .tables
                .iter()
                .filter(|(_, class, _)| *class == Class::Facts)
                .map(|(.., n)| n)
                .sum();
            assert_eq!(facts, ROWS - 1 + 3 * some(ROWS) + 3);
            assert_eq!(rows, facts + 2, "of the purges and of the peers");
            assert_eq!(look.stops, []);
        }
        other => panic!("{other:?}"),
    }
    // no file but the lock. The folders for the bytes of blobs stay, with nothing in them
    assert_eq!(files_in(&folder_of(&path)), ["lock"]);
    assert_eq!(of_old(&path).await, before);
    // a file of the host's in that folder is no store, and stops nothing
    let note = folder_of(&path).join("notes.txt");
    std::fs::write(&note, "mine").expect("write");
    let again = rehearse(&path, &mut go);
    assert!(matches!(again, Ok(Outcome::Rehearsed { .. })), "{again:?}");
    assert_eq!(std::fs::read(&note).expect("it is there"), b"mine");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert_eq!(of_new(&path).await, before);
}

/// Each line of the table "which store is in use" (MOVE.md, section 2).
#[tokio::test(flavor = "multi_thread")]
async fn which_store_is_in_use() {
    // nothing there, a new node
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("old.db");
    assert_eq!(moves(&path).expect("fresh"), Outcome::Fresh);
    before_it_is_used(&path).expect("nothing in the way");

    // the old one with a copy: the copy is no store to open, and goes when the old one is used
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    let folder = folder_of(&path);
    let mut first = |at| match at {
        At::Statements(256, _) => ControlFlow::Break(()),
        _ => ControlFlow::Continue(()),
    };
    let stopped = move_store(&path, &How::default(), &mut first);
    assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
    assert!(is_in(&folder, WORD));
    before_it_is_used(&path).expect("wiped");
    assert!(!is_in(&folder, WORD));
    assert_eq!(of_old(&path).await, before);

    // the old file is gone and there is only a copy
    let _ = move_store(&path, &How::default(), &mut first);
    let away = home.path().join("away.db");
    std::fs::rename(&path, &away).expect("away");
    assert!(matches!(moves(&path), Err(Refused::Unclear(_))));
    assert!(matches!(before_it_is_used(&path), Err(Refused::Unclear(_))));
    std::fs::rename(&away, &path).expect("back");

    // moved, and then an old file is put back
    std::fs::copy(&path, &away).expect("a copy of the old file");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    starts_again(&path);
    let empty = home.path().join("empty.db");
    std::fs::rename(&path, &empty).expect("away");
    std::fs::copy(&away, &path).expect("put back");
    assert!(matches!(moves(&path), Err(Refused::Unclear(_))));
    // nor is it opened by somebody who does not ask the move, as if it were the store
    assert!(matches!(before_it_is_used(&path), Err(Refused::Unclear(_))));
    std::fs::remove_file(&path).expect("remove");
    assert!(matches!(before_it_is_used(&path), Err(Refused::Unclear(_))));
    assert_eq!(moves(&path).expect("moved"), emptied(&path));
    std::fs::copy(&away, &path).expect("put back");
    // the same where a power cut brought back the file that said "a copy", with what was synced in it before it went. Also where the new store does not open: an error is no
    // "it is not in use", and nothing of it is wiped
    std::fs::write(folder.join("copy"), b"a copy\nin use\n").expect("mark");
    let of_the_store = |name: &str| name.starts_with("log-") || name.starts_with("own-");
    let logs: Vec<PathBuf> = std::fs::read_dir(&folder)
        .expect("list")
        .map(|e| e.expect("entry").path())
        .filter(|p| of_the_store(&p.file_name().expect("a name").to_string_lossy()))
        .collect();
    assert!(logs.len() > 1, "{logs:?}");
    let whole: Vec<Vec<u8>> = logs
        .iter()
        .map(|f| std::fs::read(f).expect("read"))
        .collect();
    for hurt in [false, true] {
        if hurt {
            logs.iter()
                .for_each(|f| std::fs::write(f, b"nothing of a store").expect("write"));
        }
        assert!(matches!(moves(&path), Err(Refused::Unclear(_))), "{hurt}");
        assert!(
            matches!(before_it_is_used(&path), Err(Refused::Unclear(_))),
            "{hurt}"
        );
        for (f, whole) in logs.iter().zip(&whole) {
            if !hurt {
                assert!(
                    std::fs::read(f).expect("read") == *whole,
                    "{f:?} was changed"
                );
            }
            std::fs::write(f, whole).expect("write");
        }
    }
    // and by no door of SQLite's is it opened: one that does not ask the move would write into it beside the store in use
    for name in [
        path.display().to_string(),
        format!("file:{}?mode=rwc", path.display()),
    ] {
        let opened = SqliteBackend::open(&*name).await.err().expect("refused");
        assert!(
            opened.to_string().contains("a move of this store"),
            "{name}: {opened}"
        );
    }
    std::fs::remove_file(&path).expect("remove");
    assert_eq!(of_new(&path).await, before, "nothing of it was wiped");

    // the mark, and no new store
    std::fs::rename(&empty, &path).expect("back");
    assert_eq!(moves(&path).expect("moved"), emptied(&path));
    assert!(!folder.join("copy").exists());
    std::fs::rename(&folder, home.path().join("gone")).expect("away");
    assert!(matches!(moves(&path), Err(Refused::Unclear(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_move_goes_on_and_a_copy_of_another_state_does_not() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    let mut seen = vec![];
    let mut stop_at = |n: u64| {
        let r = move_store(&path, &How::default(), &mut |at| {
            if let At::Statements(have, _) = at {
                seen.push(have);
                if have >= n {
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(())
        });
        assert!(matches!(r, Err(Refused::Stopped)), "{r:?}");
    };
    stop_at(1);
    stop_at(300);
    assert_eq!(seen, [256, 512], "it went on where it was");
    // A copy that says of itself that it lost something is made anew, and nothing of the word stays. No other damage is in it.
    for note in ["statements-lost", "facts-lost"] {
        let note = folder_of(&path).join(note);
        std::fs::write(&note, [1]).expect("write");
        let mut first = 0;
        let stopped = move_store(&path, &How::default(), &mut |at| {
            if let At::Statements(have, _) = at {
                first = have;
            }
            ControlFlow::Break(())
        });
        assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
        assert_eq!(first, 256, "it went on with {note:?}");
        assert!(!note.exists());
    }

    // a program that knows nothing of a move used the old store and dropped a row that the copy has
    let c = Connection::open(&path).expect("open");
    let (gone, bytes): (Vec<u8>, Vec<u8>) = c
        .query_row(
            "SELECT row_id, bytes FROM ceg_statements ORDER BY first_held_us LIMIT 1 OFFSET 9",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("one");
    for table in ["ceg_statements", "ceg_row_names"] {
        c.execute(&format!("DELETE FROM {table} WHERE row_id = ?1"), [&gone])
            .expect("drop");
    }
    drop(c);
    let signature = &bytes[bytes.len() - 64..];
    assert!(is_in(&folder_of(&path), signature));
    let now = of_old_as_it_lies(&path).await;
    assert!(is_in(&folder_of(&path), signature));
    assert_ne!(now, before);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    starts_again(&path);
    assert!(
        !is_in(home.path(), signature),
        "what was dropped is in a file"
    );
    assert_eq!(of_new(&path).await, now);
}

/// A few damaged rows stop no move: they are left out, and the new store names them at each open.
#[tokio::test(flavor = "multi_thread")]
async fn a_few_damaged_rows_are_left_out_and_named() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let whole = home.path().join("whole.db");
    let c = Connection::open(&path).expect("open");
    let ids: Vec<Vec<u8>> = [400, 200, 300, 500, 100]
        .map(|n| {
            c.query_row(
                "SELECT statement_id FROM ceg_statements ORDER BY first_held_us LIMIT 1 OFFSET ?1",
                [n],
                |r| r.get(0),
            )
            .expect("one")
        })
        .to_vec();
    c.execute("VACUUM INTO ?1", [whole.display().to_string()])
        .expect("a second one");
    let id = ids[0].clone();
    let mut bytes: Vec<u8> = c
        .query_row(
            "SELECT bytes FROM ceg_statements WHERE statement_id = ?1",
            [&id],
            |r| r.get(0),
        )
        .expect("bytes");
    let at = bytes
        .windows(WORD.len())
        .position(|w| w == WORD)
        .expect("the word");
    let its_bytes = bytes.clone();
    bytes[at] ^= 1;
    c.execute(
        "UPDATE ceg_statements SET bytes = ?1 WHERE statement_id = ?2",
        (&bytes, &id),
    )
    .expect("damage");
    let row = |of: &[u8]| -> Vec<u8> {
        c.query_row(
            "SELECT row_id FROM ceg_statements WHERE statement_id = ?1",
            [of],
            |r| r.get(0),
        )
        .expect("row")
    };
    let its_row = row(&ids[2]);
    let mut other_row = its_row.clone();
    other_row[31] ^= 1;
    c.execute_batch("PRAGMA foreign_keys = OFF").expect("off");
    let set_row = "UPDATE ceg_statements SET row_id = ?1 WHERE statement_id = ?2";
    c.execute(set_row, (&other_row, &ids[2])).expect("damage");
    for n in [1, 4] {
        let set = "UPDATE ceg_statements SET bytes = 'no bytes' WHERE statement_id = ?1";
        c.execute(set, [&ids[n]]).expect("damage");
    }
    drop(c);
    let broken = |n: usize, kind| Broken {
        table: "ceg_statements",
        key: hex::encode(&ids[n]),
        kind,
    };
    let (bytes, unreadable, its, first) = (
        broken(0, Kind::Bytes),
        broken(1, Kind::Unreadable),
        broken(2, Kind::Row),
        broken(4, Kind::Unreadable),
    );
    let told = [&first, &unreadable, &its, &bytes].map(Clone::clone);
    match rehearse(&path, &mut go).expect("rehearsed") {
        Outcome::Rehearsed {
            statements,
            without,
            ..
        } => {
            assert_eq!(statements, ROWS - 5);
            assert_eq!(without, told);
        }
        other => panic!("{other:?}"),
    }
    // Stopped when the names are written already. Then one row is whole again, and it is not left out either. And after a second stop one was
    // erased in the old store, and it is nobody's loss any more.
    for change in 0..2 {
        let stopped = move_store(&path, &How::default(), &mut |at| match at {
            At::Compared(..) => ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        });
        assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
        let c = Connection::open(&path).expect("open");
        if change == 0 {
            c.execute(set_row, (&its_row, &ids[2])).expect("mend");
        } else {
            let erase = "DELETE FROM ceg_statements WHERE statement_id = ?1";
            assert_eq!(c.execute(erase, [&ids[1]]).expect("erase"), 1);
        }
    }
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    // it answers as the store that never had these three
    let c = Connection::open(&whole).expect("open");
    for id in [&ids[0], &ids[1], &ids[4]] {
        for table in ["ceg_row_names", "ceg_statements"] {
            let sql = format!("DELETE FROM {table} WHERE row_id = ?1");
            let row: Vec<u8> = c
                .query_row(
                    "SELECT row_id FROM ceg_statements WHERE statement_id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .expect("row");
            c.execute(&sql, [row]).expect("drop");
        }
    }
    drop(c);
    starts_again(&path);
    assert_eq!(of_new(&path).await, of_old(&whole).await);
    // and says at each open what is lost, until somebody offers it again
    let again = decode_statement(&its_bytes).expect("decode");
    let mut both = vec![&bytes, &first];
    both.sort_by(|a, b| a.key.cmp(&b.key));
    let opens = [both.clone(), both, vec![&first]];
    for (n, left) in opens.into_iter().enumerate() {
        let b = CegBackend::open(folder_of(&path)).await.expect("open");
        let news = b.news();
        let said = news
            .left_at_move
            .iter()
            .map(|l| (&*l.table, &*l.key, &*l.kind));
        let known = left.iter().map(|b| (b.table, &*b.key, b.kind.name()));
        assert_eq!(said.collect::<Vec<_>>(), known.collect::<Vec<_>>());
        // the names are known, so all else can be believed
        assert!(!news.is_well() && !news.records_lost);
        let mut signals = b.signals();
        let mut told = std::iter::from_fn(|| signals.try_recv().ok());
        let how_many = left.len() as u64;
        assert!(told.any(|s| s == Signal::LeftAtMove { how_many }));
        if n == 1 {
            assert!(b.put_edition2_statement(&again).await.expect("offered"));
        }
    }
}

/// Where more of a table is damaged it may be this program that cannot read it, so nothing is done before somebody has said that it is to go on.
#[tokio::test(flavor = "multi_thread")]
async fn many_damaged_rows_stop_it() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 40).await;
    let hurt = |n: i64| {
        let c = Connection::open(&path).expect("open");
        let set = "UPDATE ceg_statements SET bytes = 'no bytes' WHERE statement_id IN \
                   (SELECT statement_id FROM ceg_statements WHERE typeof(bytes) = 'blob' ORDER BY first_held_us LIMIT ?1)";
        assert_eq!(c.execute(set, [n]).expect("damage"), n as usize);
    };
    hurt(3);
    let rehearsed = rehearse(&path, &mut go);
    assert!(matches!(rehearsed, Ok(Outcome::Rehearsed { ref without, .. }) if without.len() == 3));
    hurt(1);
    std::fs::remove_dir_all(folder_of(&path)).expect("remove");
    match moves(&path) {
        Err(Refused::Damaged(rows)) => {
            assert!(rows.len() == 4 && rows.iter().all(|b| b.table == "ceg_statements"));
            let said = Refused::Damaged(rows).to_string();
            assert!(
                said.contains("4 rows") && said.contains("unreadable"),
                "{said}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(!folder_of(&path).exists(), "something was written");
    assert_eq!(look(&path).expect("look").stops, [], "something was marked");
    let how = How {
        without_damaged: true,
        ..How::default()
    };
    assert_eq!(
        move_store(&path, &how, &mut go).expect("moved"),
        moved(&path)
    );
    starts_again(&path);
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    assert_eq!(new.news().left_at_move.len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn somebody_else_has_it() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let other = Connection::open(&path).expect("open");
    let _: i64 = other
        .query_row("SELECT count(*) FROM ceg_statements", [], |r| r.get(0))
        .expect("read");
    assert!(matches!(moves(&path), Err(Refused::InUse)));
    assert!(!folder_of(&path).exists(), "something was made");
    drop(other);
    // while it runs nobody else reads or writes, and a second move is told so
    let mut asked = 0;
    let done = move_store(&path, &How::default(), &mut |at| {
        if at == At::Beginning {
            // it is not held yet, and every start does the same to it
            return ControlFlow::Continue(());
        }
        if asked == 0 {
            let c = Connection::open(&path).expect("open");
            c.execute_batch("PRAGMA busy_timeout = 0").expect("pragma");
            assert!(
                c.execute("DELETE FROM ceg_statements", []).is_err(),
                "an erasure was confirmed"
            );
            drop(c);
            assert!(matches!(moves(&path), Err(Refused::InUse)));
            assert!(matches!(before_it_is_used(&path), Err(Refused::InUse)));
        }
        asked += 1;
        ControlFlow::Continue(())
    });
    assert_eq!(done.expect("moved"), moved(&path));
    assert!(asked > 3);
}

/// A host that still has the old store open, here as a node has it, with its readers. It is told so, and goes on with it; when it has closed the store it can move it.
#[tokio::test(flavor = "multi_thread")]
async fn the_host_itself_has_it_open() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    let node = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    assert_eq!(answers(&node).await, before);
    let said = moves(&path);
    assert!(matches!(said, Err(Refused::InUse)), "{said:?}");
    assert!(!folder_of(&path).exists(), "something was made");
    // it reads and writes as before
    assert_eq!(answers(&node).await, before);
    let one = decode_statement(&statement(ROWS + 1, None)).expect("decode");
    assert!(node.put_edition2_statement(&one).await.expect("put"));
    let before = answers(&node).await;
    drop(node);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert_eq!(of_new(&path).await, before);
}

/// A damaged fact and damaged bytes are left out as a damaged statement is, and nothing of them comes into the new store. It says from then on that records
/// are lost, for nobody can offer them again.
#[tokio::test(flavor = "multi_thread")]
async fn damaged_facts_are_left_out_and_named() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let c = Connection::open(&path).expect("open");
    let (first, second) = (sha(&blob(0)), sha(&blob(1)));
    let spoilt =
        "UPDATE federation_blobs SET bytes_inline = zeroblob(size_bytes) WHERE sha256 = ?1";
    assert_eq!(c.execute(spoilt, [&first[..]]).expect("damage"), 1);
    c.execute_batch("PRAGMA ignore_check_constraints = ON")
        .expect("no rules");
    let no_time = "UPDATE federation_blobs SET first_seen_at = 'soon' WHERE sha256 = ?1";
    assert_eq!(c.execute(no_time, [&second[..]]).expect("damage"), 1);
    let least = "SELECT min(request_id) FROM local_removal_acks";
    let request: Vec<u8> = c.query_row(least, [], |r| r.get(0)).expect("one");
    let no_number = "UPDATE local_removal_acks SET acked_at_ms = 'no number' WHERE request_id = ?1";
    assert_eq!(c.execute(no_number, [&request]).expect("damage"), 1);
    drop(c);
    let broken = |table, key: &[u8], kind| Broken {
        table,
        key: hex::encode(key),
        kind,
    };
    let mut all = vec![
        broken("federation_blobs", &first, Kind::Bytes),
        broken("federation_blobs", &second, Kind::Unreadable),
    ];
    all.sort_by(|a, b| a.key.cmp(&b.key));
    all.push(broken("local_removal_acks", &request, Kind::Unreadable));
    match rehearse(&path, &mut go).expect("rehearsed") {
        Outcome::Rehearsed { without, .. } => assert_eq!(without, all),
        other => panic!("{other:?}"),
    }
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    starts_again(&path);
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    for (n, is_held) in [(0, false), (1, false), (2, true)] {
        let held = new.holds_blob(&sha(&blob(n))).await.expect("held");
        assert_eq!(held, is_held, "{n}");
    }
    let news = new.news();
    let said = news
        .left_at_move
        .iter()
        .map(|l| (&*l.table, &*l.key, &*l.kind));
    let known = all.iter().map(|b| (b.table, &*b.key, b.kind.name()));
    assert_eq!(said.collect::<Vec<_>>(), known.collect::<Vec<_>>());
    assert!(news.records_lost, "a \"no\" is believed");
}

/// A text that is no text is damage like any other: it is told with the name of its row, and the move goes on without that row. That is so also where it stands in the key
/// of a line, or beside the bytes of a statement that are whole themselves.
#[tokio::test(flavor = "multi_thread")]
async fn a_text_that_is_none_is_damage_that_can_be_named() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 40).await;
    let c = Connection::open(&path).expect("open");
    c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
        .expect("no rules");
    let one = |n: i64, what: &str| -> Vec<u8> {
        let sql =
            format!("SELECT {what} FROM ceg_statements ORDER BY first_held_us LIMIT 1 OFFSET ?1");
        c.query_row(&sql, [n], |r| r.get(0)).expect("one")
    };
    let hurts: [(&str, Vec<u8>, Kind, &str); 6] = [
        // the names that a row gives are made from it, and have no name of their own
        (
            "ceg_statements",
            one(11, "row_id"),
            Kind::Row,
            "UPDATE ceg_row_names SET role = CAST(x'ff61' AS TEXT) WHERE row_id = ?1",
        ),
        ("ceg_statements", one(5, "statement_id"), Kind::Row, "UPDATE ceg_statements SET iss = CAST(x'ff61' AS TEXT) WHERE statement_id = ?1"),
        ("ceg_statements", one(7, "statement_id"), Kind::Row, "UPDATE ceg_statements SET sub = x'61' WHERE statement_id = ?1"),
        ("federation_streams", vec![0xff, 0x61], Kind::Unreadable, "INSERT INTO federation_streams (stream_id, cohort_scope) SELECT CAST(?1 AS TEXT), 'self'"),
        ("ceg_fold_state", one(9, "row_id"), Kind::Unreadable, "INSERT INTO ceg_fold_state (row_id, family, tier, replicated, plane, slot) VALUES (?1, 'f', 't', 0, 'p', 's')"),
        ("ceg_fold_reads", one(9, "row_id"), Kind::Unreadable, "INSERT INTO ceg_fold_reads (read_key, row_id) VALUES (x'00', ?1)"),
    ];
    for (table, key, _, sql) in &hurts {
        assert_eq!(c.execute(sql, [key]).expect(table), 1, "{table}");
    }
    drop(c);
    let mut told = match rehearse(&path, &mut go).expect("rehearsed") {
        Outcome::Rehearsed { without, .. } => {
            let told = without.iter().map(|b| (b.table, b.kind));
            told.collect::<Vec<_>>()
        }
        other => panic!("{other:?}"),
    };
    let mut known: Vec<_> = hurts.iter().map(|h| (h.0, h.2)).collect();
    known.sort_by_key(|k| k.0);
    told.sort_by_key(|k| k.0);
    assert_eq!(told, known);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    starts_again(&path);
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    assert_eq!(new.news().left_at_move.len(), 6);
}

/// Nodes of an agent's graph, and whether each is carried over: its measurements, their sums and the second copy of its audit are not.
#[cfg(feature = "cirisgraph")]
const NODES: [(&str, &str, &str, bool); 7] = [
    ("metric_1", "LOCAL", "tsdb_data", false),
    ("another_1", "LOCAL", "tsdb_data", true),
    ("day_1", "ENVIRONMENT", "task_summary", false),
    ("audit_1", "LOCAL", "audit_entry", false),
    ("incident_1", "LOCAL", "audit_entry", false),
    ("consent_audit/1", "IDENTITY", "audit_entry", true),
    ("audit_2", "LOCAL", "concept", true),
];

/// Rows that are not carried over stop nothing and go with the content of the old file: of a table of an earlier form, of one that holds what is made again, and rows of a moved
/// table that the new store has no place for. A table that somebody else made stays there, and nothing touches it.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_carried_over_goes_with_the_old_content() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    old_free_pages(&path);
    let c = Connection::open(&path).expect("open");
    #[cfg(feature = "cirisgraph")]
    for (id, scope, kind, _) in NODES {
        let node = "INSERT INTO cirisgraph_nodes (node_id, scope, node_type, attributes, updated_by) VALUES (?1, ?2, ?3, '{\"w\":\"LEFT-WORDS\"}', 'me')";
        c.execute(node, [id, scope, kind]).expect("a node");
        let edge = "INSERT INTO cirisgraph_edges (edge_id, source_node_id, target_node_id, scope, relationship) VALUES ('of ' || ?1, ?1, ?1, ?2, 'r')";
        c.execute(edge, [id, scope]).expect("an edge");
    }
    c.execute_batch(
        "PRAGMA foreign_keys = OFF; \
         INSERT INTO canonical_role_withdrawal VALUES ('key-a', '2026-12-01T00:00:00Z', 'd', NULL, 'h'); \
         INSERT INTO federation_peer_metadata (key_id, alias, persist_row_hash) VALUES ('key-b', 'LEFT-WORDS', 'h'); \
         INSERT INTO cirislens_maintenance_locks (lock_key, locked_by, locked_at) VALUES ('LEFT-WORDS', 'x', 'y'); \
         INSERT INTO federation_group_tips VALUES ('family', 'b', 'c', 'd', '\"LEFT-WORDS\"', NULL, 'g'); \
         CREATE TABLE the_hosts_own (words TEXT); INSERT INTO the_hosts_own VALUES ('THE-HOSTS-WORDS');",
    )
    .expect("rows");
    drop(c);
    let l = look(&path).expect("look");
    #[cfg(feature = "cirisgraph")]
    assert!(
        matches!(l.no_place[..], [("cirisgraph_nodes", _, 4)]),
        "{:?}",
        l.no_place
    );
    assert_eq!(
        (l.stops, l.others),
        (vec![], vec![("the_hosts_own".into(), 1)])
    );
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert!(is_in(home.path(), b"LEFT-WORDS"));
    starts_again(&path);
    #[cfg(feature = "cirisgraph")]
    {
        use ciris_persist::graph::types::{EdgeDirection, GraphScope};
        use ciris_persist::graph::GraphService as _;
        let new = CegBackend::open(folder_of(&path)).await.expect("open");
        for (id, scope, _, is_there) in NODES {
            let scope = match scope {
                "LOCAL" => GraphScope::Local,
                "IDENTITY" => GraphScope::Identity,
                _ => GraphScope::Environment,
            };
            let node = new.get_node(id, scope).await.expect("read");
            assert_eq!(node.is_some(), is_there, "{id}");
            let edges = new
                .get_edges_for_node(id, scope, EdgeDirection::Both, None)
                .await
                .expect("read");
            assert_eq!(edges.len(), usize::from(is_there), "{id}");
        }
    }
    let old = std::fs::read(&path).expect("read");
    assert!(!old.windows(10).any(|w| w == b"LEFT-WORDS"));
    let c = Connection::open(&path).expect("open");
    let words: String = c
        .query_row("SELECT words FROM the_hosts_own", [], |r| r.get(0))
        .expect("it stays");
    assert_eq!(words, "THE-HOSTS-WORDS");
    let tables: i64 = c
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .expect("a number");
    assert_eq!(tables, 2, "the history and the host's");
}

/// The names of a graph are made with the device's content master. Where there is none one is made, as by its first use; one that cannot be had is no reason to make another.
#[cfg(feature = "cirisgraph")]
#[tokio::test(flavor = "multi_thread")]
async fn a_graph_needs_the_content_master() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    // nobody else may have the file while it is moved, so each change opens it anew
    let set = |sql: &str, values: &[String]| {
        let c = Connection::open(&path).expect("open");
        let n = c.execute(sql, rusqlite::params_from_iter(values));
        assert_eq!(n.expect(sql), 1);
    };
    let node = "INSERT INTO cirisgraph_nodes (node_id, scope, node_type, attributes, updated_by) VALUES (?1, 'LOCAL', 'a', ?2, 'me')";
    let attributes = format!("{{\"words\":\"{}\"}}", word());
    set(node, &[word(), attributes]);
    let stops = |r| match r {
        Err(Refused::Stops(l)) => l.stops,
        other => panic!("{other:?}"),
    };
    // none yet: it is made in the old store, so that a move that is stopped goes on with the same one
    let without = home.path().join("without.db");
    std::fs::copy(&path, &without).expect("copy");
    let made = || -> String {
        let c = Connection::open(&without).expect("open");
        let sql = "SELECT coalesce(master_key_b64, key_kind) FROM federation_content_master";
        c.query_row(sql, [], |r| r.get(0)).expect("it is made")
    };
    let stopped = move_store(&without, &How::default(), &mut |_| ControlFlow::Break(()));
    assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
    let master = made();
    assert_eq!(moves(&without).expect("moved"), moved(&without));
    assert_eq!(made(), master);
    // one that cannot be read is no reason to make another
    let master = "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) VALUES (0, 'software', ?1, 'a test')";
    set(master, &["no key".into()]);
    let unread = stops(moves(&path));
    assert!(
        matches!(&unread[..], [Stop::NoMaster(_, 1, why)] if !why.contains("no key")),
        "{unread:?}"
    );
    use base64::Engine as _;
    let key = base64::engine::general_purpose::STANDARD.encode([3; 32]);
    set(
        "UPDATE federation_content_master SET master_key_b64 = ?1",
        &[key],
    );
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    use ciris_persist::graph::{types::GraphScope, GraphService as _};
    for path in [&path, &without] {
        starts_again(path);
        let new = CegBackend::open(folder_of(path)).await.expect("open");
        let node = new
            .get_node(&word(), GraphScope::Local)
            .await
            .expect("read");
        assert_eq!(node.expect("it is there").attributes["words"], word());
    }
}

/// Facts changed in the old store while a part of the copy was there: by a program that knows nothing of a move. The copy is made anew, and what was taken away is in
/// no file.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_with_facts_of_another_state_is_made_anew() {
    let mut stop = |at| match at {
        At::Asked(_) => ControlFlow::Break(()),
        _ => ControlFlow::Continue(()),
    };
    let gone = [
        "DELETE FROM purge_executions WHERE notice_id = (SELECT min(notice_id) FROM purge_executions)",
        "UPDATE announced_peers SET claimed_identity_type = 'another'",
        "DELETE FROM federation_blobs WHERE sha256 = (SELECT min(sha256) FROM federation_blobs WHERE bytes_inline IS NOT NULL)",
    ];
    for change in gone {
        let home = tempfile::tempdir().expect("tempdir");
        let path = old_store(home.path()).await;
        let stopped = move_store(&path, &How::default(), &mut stop);
        assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
        let c = Connection::open(&path).expect("open");
        c.execute_batch("PRAGMA foreign_keys = OFF").expect("off");
        assert_eq!(c.execute(change, []).expect(change), 1);
        drop(c);
        let now = of_old_as_it_lies(&path).await;
        let (done, again) = moves_on(&path);
        assert_eq!(done.expect("moved"), moved(&path));
        assert!(again, "it went on with the copy of another state: {change}");
        assert_eq!(of_new(&path).await, now);
    }
}

/// One bit of the copy goes wrong behind its last batch: the comparison says so, and the old store stays the one in use.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_is_not_the_same_changes_nothing() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    let folder = folder_of(&path);
    let spoil = || {
        for e in std::fs::read_dir(&folder).expect("list") {
            let file = e.expect("entry").path();
            // nobody else reads the lock on Windows
            let Ok(mut bytes) = std::fs::read(&file) else {
                continue;
            };
            if let Some(at) = bytes.windows(WORD.len()).position(|w| w == WORD) {
                bytes[at] ^= 1;
                std::fs::write(&file, bytes).expect("write");
                return;
            }
        }
        panic!("nothing to spoil");
    };
    let done = move_store(&path, &How::default(), &mut |at| {
        if matches!(at, At::Statements(have, whole) if have == whole) {
            spoil();
        }
        ControlFlow::Continue(())
    });
    assert!(matches!(done, Err(Refused::Differs(..))), "{done:?}");
    assert!(!is_in(&folder, WORD), "the copy is left");
    assert_eq!(of_old(&path).await, before);
    // the next start does not do all again to find the same
    let note = PathBuf::from(format!("{}.ceg-differs", path.display()));
    let found = |r: &Result<Outcome, Refused>| matches!(r, Err(Refused::DiffersAsBefore(_)));
    assert!(note.exists() && found(&moves(&path)));
    // but where the host says so,
    let how = How {
        again: true,
        ..How::default()
    };
    let begun = move_store(&path, &how, &mut |_| ControlFlow::Break(()));
    assert!(matches!(begun, Err(Refused::Stopped)), "{begun:?}");
    assert!(found(&moves(&path)));
    // for a rehearsal, and what went through is no difference any more,
    let said = std::fs::read_to_string(&note).expect("it is written down");
    let how = How {
        rehearse: true,
        ..How::default()
    };
    let rehearsed = move_store(&path, &how, &mut go);
    assert!(
        matches!(rehearsed, Ok(Outcome::Rehearsed { .. })),
        "{rehearsed:?}"
    );
    assert!(!note.exists());
    // and for another version
    let of_another = said.replacen(env!("CARGO_PKG_VERSION"), "1.2.3", 1);
    assert_ne!(of_another, said);
    std::fs::write(&note, of_another).expect("write");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert!(!note.exists());
    assert_eq!(of_new(&path).await, before);
}

/// Pages that were free before `secure_delete` was set, with the word in each.
fn old_free_pages(path: &Path) {
    let c = Connection::open(path).expect("open");
    c.execute_batch(
        "PRAGMA secure_delete = OFF; CREATE TABLE t (a); \
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000) \
         INSERT INTO t SELECT 'SOMEBODYS-WORDS' || i || hex(zeroblob(1000)) FROM n; \
         DROP TABLE t; PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .expect("fill");
    let free: i64 = c
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .expect("free");
    assert!(free > 1000);
}

/// What is left of the old file stops no node that was moved: a reader of it, or damage. The host is told, and the next start looks again.
#[tokio::test(flavor = "multi_thread")]
async fn trouble_with_the_old_file_stops_no_moved_node() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let away = home.path().join("away.db");
    std::fs::copy(&path, &away).expect("a copy of the old file");
    let before = of_old(&path).await;
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    let reads = |path: &Path| {
        let c = Connection::open(path).expect("open");
        let n: rusqlite::Result<i64> = c.query_row(
            "SELECT count(*) > 0 FROM refinery_schema_history",
            [],
            |r| r.get(0),
        );
        (c, n)
    };
    let could_not_look = |said: Result<Outcome, Refused>| match said {
        Ok(Outcome::New {
            folder,
            old: OldFile::Holds(_),
        }) => folder == folder_of(&path),
        other => panic!("{other:?}"),
    };
    // also before it was emptied: then all stays as it is
    for is_empty in [false, true] {
        let (reader, n) = reads(&path);
        assert_eq!(n, Ok(1));
        assert!(could_not_look(moves(&path)));
        let new = CegBackend::open(folder_of(&path)).await.expect("it opens");
        assert!(matches!(new.news().old_file, OldFile::Holds(_)) && !new.news().is_well());
        assert_eq!(answers(&new).await, before);
        drop((new, reader));
        if !is_empty {
            starts_again(&path);
        }
    }
    assert_eq!(moves(&path).expect("moved"), emptied(&path));
    // the page with the names of all tables
    let whole = std::fs::read(&path).expect("read");
    let mut hurt = whole.clone();
    hurt[..4096].fill(0xA5);
    std::fs::write(&path, &hurt).expect("write");
    assert!(could_not_look(moves(&path)));
    assert_eq!(of_new(&path).await, before);
    // but one that was put back has no mark, and is no leftover, whoever has it open
    std::fs::copy(&away, &path).expect("put back");
    let (reader, n) = reads(&path);
    assert_eq!(n, Ok(1));
    assert!(matches!(moves(&path), Err(Refused::InUse)));
    drop(reader);
    assert!(matches!(moves(&path), Err(Refused::Unclear(_))));
    std::fs::write(&path, &whole).expect("write");
    assert_eq!(moves(&path).expect("moved"), emptied(&path));
}

/// SQLite builds all that stays in the file anew in memory to make it shorter. So with much in it that is somebody else's the file keeps its length, and nothing of what was moved
/// is in it.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_with_much_that_is_somebody_elses_keeps_its_length() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let c = Connection::open(&path).expect("open");
    c.execute_batch(
        "CREATE TABLE the_hosts_own (name TEXT, words TEXT); \
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20) \
         INSERT INTO the_hosts_own SELECT 'KEPT-WORDS' || i, hex(zeroblob(500000)) FROM n; \
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .expect("twenty rows of a megabyte");
    drop(c);
    let long = std::fs::metadata(&path).expect("it is there").len();
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert_eq!(moves(&path).expect("it is in use"), emptied(&path));
    let is_there = |word: &[u8]| {
        let old = std::fs::read(&path).expect("read");
        old.windows(word.len()).any(|w| w == word)
    };
    assert!(is_there(b"KEPT-WORDS") && !is_there(WORD));
    let now = std::fs::metadata(&path).expect("it is there").len();
    assert!(now >= long, "{now} of {long}");
    // it is done, and is not done again
    let mut at = vec![];
    let done = move_store(&path, &How::default(), &mut |now| {
        at.push(now);
        ControlFlow::Continue(())
    });
    assert_eq!((done.expect("it is in use"), at), (emptied(&path), vec![]));
}

/// Rows that the store held before v62.0.3. SQLite's columns for the place that a row states and for whom it is came later and are empty for them, so its two answers
/// that go by them are wrong. The new store reads the bytes. This stops no move, and any other difference in the same answers does.
#[tokio::test(flavor = "multi_thread")]
async fn rows_that_are_older_than_their_columns() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = empty_store(home.path()).await;
    let rows: Vec<RowId> = {
        let c = Connection::open(&path).expect("open");
        let members = ["cohort_scope", "cohort_scope", "for_key_id", "for_key_id"];
        let rows = members.into_iter().zip(0..).map(|(member, n)| {
            let value = if n < 2 { "self" } else { "them" };
            let st = statement_in("chat:a", n, Some((member, t(value))));
            let row = decode_statement(&st).expect("decode");
            assert!(put_row_sqlite(&c, &row).expect("put"));
            row.row_id
        });
        rows.collect()
    };
    let older = |row: &RowId, set: &str| {
        let c = Connection::open(&path).expect("open");
        let sql = format!("UPDATE ceg_statements SET {set} WHERE row_id = ?1");
        assert_eq!(c.execute(&sql, [&row.0[..]]).expect("update"), 1);
    };
    // the first and the third are old ones
    older(&rows[0], "placement = NULL, recipient = NULL");
    older(&rows[2], "placement = NULL, recipient = NULL");
    async fn asked<D: FederationDirectory>(d: &D) -> [Vec<RowId>; 2] {
        let all = usize::MAX;
        [
            d.edition2_rows_open_of_key("me", None, all)
                .await
                .expect("open"),
            d.edition2_rows_addressed_to("them", None, all)
                .await
                .expect("addressed"),
        ]
    }
    let sorted = |mut rows: Vec<RowId>| {
        rows.sort();
        rows
    };
    let of_sqlite = {
        let b = SqliteBackend::open(path.display().to_string())
            .await
            .expect("open");
        asked(&b).await
    };
    assert_eq!(
        of_sqlite,
        [sorted(vec![rows[0], rows[2], rows[3]]), vec![rows[3]]],
        "SQLite knows nothing of the old ones"
    );
    let old = std::fs::read(&path).expect("read");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    let told = sorted(vec![rows[2], rows[3]]);
    assert_eq!(asked(&new).await, [told.clone(), told]);
    drop(new);

    // a row that has its columns, and wrong ones
    for (row, set) in [
        (rows[1], "placement = 'federation'"),
        (rows[3], "recipient = 'somebody'"),
    ] {
        std::fs::remove_dir_all(folder_of(&path)).expect("remove");
        std::fs::write(&path, &old).expect("write");
        older(&row, set);
        let said = moves(&path);
        assert!(matches!(said, Err(Refused::Differs(..))), "{set}: {said:?}");
        _ = std::fs::remove_file(home.path().join("old.db.ceg-differs"));
        std::fs::create_dir_all(folder_of(&path)).expect("a folder");
    }
}

/// The old store's own open adds something to the rows that were there before an update. If it was killed there, the move does the rest first.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_that_was_not_finished_is_finished_first() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = empty_store(home.path()).await;
    let family = &ciris_persist::federation::edition2::index_reads::room_families()[0];
    let row = decode_statement(&statement_in(family, 1, None)).expect("decode");
    let c = Connection::open(&path).expect("open");
    assert!(put_row_sqlite(&c, &row).expect("put"));
    drop(c);
    for not_yet in [
        "DELETE FROM ceg_room_rows",
        "UPDATE ceg_statements SET index_v = 0",
    ] {
        let c = Connection::open(&path).expect("open");
        assert_eq!(c.execute(not_yet, []).expect("one row"), 1);
        drop(c);
        let l = look(&path).expect("look");
        assert_eq!(l.stops, [Stop::NotOpenedToTheEnd], "{not_yet}");
        let mut at = vec![];
        let done = rehearse(&path, &mut |now| {
            at.push(now);
            ControlFlow::Continue(())
        });
        assert!(matches!(done, Ok(Outcome::Rehearsed { .. })), "{done:?}");
        assert_eq!(at[0], At::Beginning, "{not_yet}");
        assert_eq!(look(&path).expect("look").stops, [], "{not_yet}");
    }
    assert_eq!(moves(&path).expect("moved"), moved(&path));
}

/// What is at the path and is no store of an older release: nothing of SQLite at all begins a new node, an empty file as well, and a file of somebody else is left alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_is_no_store() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("old.db");
    std::fs::write(&path, b"").expect("an empty file");
    assert_eq!(moves(&path).expect("fresh"), Outcome::Fresh);
    assert_eq!(std::fs::metadata(&path).expect("it stays").len(), 0);
    let c = Connection::open(&path).expect("open");
    c.execute_batch("CREATE TABLE somebodys (words TEXT); INSERT INTO somebodys VALUES ('theirs')")
        .expect("another program's");
    drop(c);
    let theirs = std::fs::read(&path).expect("read");
    for _ in 0..2 {
        let said = moves(&path).expect_err("refused");
        assert!(matches!(said, Refused::Old(_)), "{said:?}");
        assert!(
            said.to_string().contains("persist did not create"),
            "{said}"
        );
    }
    let opened = CegBackend::open(folder_of(&path)).await.err();
    let said = opened.expect("refused").to_string();
    assert!(said.contains("persist did not create"), "{said}");
    assert!(
        std::fs::read(&path).expect("read") == theirs,
        "it was changed"
    );
    // one of an agent from before 2.9 is told as that, for the agent to put it aside
    std::fs::remove_file(&path).expect("remove");
    let c = Connection::open(&path).expect("open");
    c.execute_batch(
        "CREATE TABLE tasks (a); CREATE TABLE thoughts (a); CREATE TABLE graph_nodes (a)",
    )
    .expect("an old agent's");
    drop(c);
    let said = moves(&path).expect_err("refused").to_string();
    assert!(
        said.contains("persist did not create")
            && said.contains("an agent from before 2.9 made it"),
        "{said}"
    );
    std::fs::write(&path, b"no database, whoever wrote it").expect("write");
    assert!(CegBackend::open(folder_of(&path)).await.is_err());
}

/// It was stopped between the mark and the word for it in the new store, and at the next start somebody has the old file open. The change was made, and the host
/// is told so: it is not to open the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_marked_file_that_somebody_has_open_is_no_store_in_use() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    assert!(!comes_to_its_end(&path, "after the mark"));
    let reader = Connection::open(&path).expect("open");
    let _: i64 = reader
        .query_row("SELECT count(*) FROM ceg_statements", [], |r| r.get(0))
        .expect("read");
    let said = moves(&path);
    assert!(
        matches!(&said, Err(Refused::AfterTheChange(why)) if matches!(**why, Refused::InUse)),
        "{said:?}"
    );
    drop(reader);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert_eq!(of_new(&path).await, before);
}

/// The power goes at operations all along on the new store's files, with what was not safe there, missing or torn. The old file is on the machine's own disk:
/// it is as it was before the mark or behind it. After each cut exactly one store is in use, and the next call ends the move. It goes on with what is there and
/// never begins anew: a batch is whole when its statements are there.
#[tokio::test(flavor = "multi_thread")]
async fn a_power_cut_under_the_new_store() {
    ask_few();
    // a store of a few statements, then one of two batches: some of the operations, or every one with `CIRIS_MOVE_CUTS=all`
    let [few, two_batches] = if every_cut() { [1, 1] } else { [5, 16] };
    cuts_under(12, few).await;
    cuts_under(300, two_batches).await;
}

/// The tests that move a store hundreds of times ask both stores about a few rows only. That is also so in the processes that they start.
fn ask_few() {
    std::env::set_var("CIRIS_MOVE_ASKS_FEW", "1");
}

/// Whether a run takes every cut and every kill there is.
fn every_cut() -> bool {
    std::env::var("CIRIS_MOVE_CUTS").is_ok()
}

async fn cuts_under(rows: u64, every: usize) {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), rows).await;
    let before = of_old(&path).await;
    // all of it in the one file, so that a copy of the file is the store
    Connection::open(&path)
        .expect("open")
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .expect("checkpoint");
    let disk = SimFiles::from_disk(Disk::default(), true);
    put_disk(&folder_of(&path).display().to_string(), &disk);
    let moved_or_emptied =
        |path: &Path, done: &Outcome| [moved(path), emptied(path)].contains(done);
    // the old file at the mark, and how many operations there were then
    let marks: Arc<Mutex<Vec<(usize, PathBuf)>>> = Arc::default();
    let look = (marks.clone(), disk.clone(), path.clone());
    at_each_point(move |name| {
        let (marks, disk, path) = &look;
        if name.ends_with("the mark") {
            let mut marks = marks.lock().expect("marks");
            let kept = PathBuf::from(format!("{}.{}", path.display(), marks.len()));
            let wal = std::fs::metadata(format!("{}-wal", path.display())).map_or(0, |m| m.len());
            assert_eq!(wal, 0, "the file alone is not the whole store");
            std::fs::copy(path, &kept).expect("copy");
            marks.push((disk.record().len(), kept));
        }
    });
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    at_each_point(|_| ());
    let record = Arc::new(disk.record());
    let marks = marks.lock().expect("marks").clone();
    let [(at, unmarked), (same, marked)] = &marks[..] else {
        panic!("{marks:?}");
    };
    assert_eq!(
        at, same,
        "the new store was written while the mark was made"
    );
    assert!(*at > 30 && record.len() > *at, "{at} of {}", record.len());
    let (at, unmarked, marked) = (*at, unmarked.clone(), marked.clone());

    // and every kind of disk around the mark
    let near = |n: usize| n.abs_diff(at) <= if every == 1 { 3 } else { 1 };
    let mut cuts: Vec<(usize, u64, bool)> = vec![];
    for n in (0..=record.len()).filter(|n| n % every == 0 || near(*n)) {
        let next = cuts.len() as u64 % 5;
        for variant in (0..5).filter(|v| near(n) || *v == next) {
            // before every third one the host uses the old store again, and the copy goes; the others go on with what is left of it
            let used = cuts.len().is_multiple_of(3);
            cuts.push((n, variant, used));
        }
    }
    println!(
        "{rows} statements: {} cuts, the mark is at {at} of {}",
        cuts.len(),
        record.len()
    );
    let mut tasks = vec![];
    for part in cuts.chunks(cuts.len().div_ceil(4)) {
        let (part, record, before) = (part.to_vec(), record.clone(), before.clone());
        let (unmarked, marked) = (unmarked.clone(), marked.clone());
        tasks.push(tokio::spawn(async move {
            for (n, variant, used) in part {
                for old in [&unmarked, &marked] {
                    let is_marked = old == &marked;
                    if (n < at && is_marked) || (n > at && !is_marked) {
                        continue;
                    }
                    let what = format!("after {n}, kind {variant}, marked {is_marked}");
                    let home = tempfile::tempdir().expect("tempdir");
                    let path = home.path().join("old.db");
                    std::fs::copy(old, &path).expect("copy");
                    let name = folder_of(&path).display().to_string();
                    let left = record.disk(n, variant, &mut Rng(n as u64));
                    put_disk(&name, &SimFiles::from_disk(left, true));
                    if !is_marked && used {
                        before_it_is_used(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                        assert_eq!(of_old(&path).await, before, "{what}");
                    }
                    let (done, again) = moves_on(&path);
                    let done = done.unwrap_or_else(|e| panic!("{what}: {e}"));
                    // where the new store knew already that it is in use, this was the next start
                    assert!(moved_or_emptied(&path, &done), "{what}: {done:?}");
                    assert!(!again, "{what}: it threw away what was done");
                    starts_again(&path);
                    assert_eq!(of_new(&path).await, before, "{what}");
                    take_disk(&name);
                }
            }
        }));
    }
    for t in tasks {
        t.await.expect("a part");
    }
}

/// **Whatever goes out of the old file goes for good.** The process ended between the mark and the emptying, and before the next start something of the new store is lost
/// or damaged. The old file has all of it still, and nobody has used the new one: so it is made anew, and nothing is missing.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_lost_behind_the_mark_is_made_anew() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let first = old_store_of(home.path(), FEW_ROWS).await;
    let before = of_old(&first).await;
    assert!(
        !comes_to_its_end(&first, "after the mark"),
        "it was not ended"
    );
    assert!(says_moved(&first));
    let of = |folder: &Path, end: &str| -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(folder)
            .expect("list")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.is_file() && p.to_string_lossy().contains(end))
            .collect();
        files.sort();
        files
    };
    type Hurts<'a> = (&'a str, &'a dyn Fn(&Path));
    let middle = |folder: &Path, log: &str| {
        let log = &of(folder, log)[0];
        let mut bytes = std::fs::read(log).expect("read");
        // in the middle of what was written, and not behind it
        let end = bytes.iter().rposition(|b| *b != 0).expect("something");
        bytes[end / 2..end / 2 + 64].fill(0xA5);
        std::fs::write(log, bytes).expect("write");
    };
    let hurts: [Hurts; 6] = [
        ("nothing", &|_| ()),
        ("a statement in the middle", &|f| middle(f, "log-0")),
        ("a fact in the middle", &|f| middle(f, "own-0")),
        ("a blob", &|f| {
            let mut pieces = vec![];
            for part in std::fs::read_dir(f.join("bytes")).expect("list") {
                pieces.extend(of(&part.expect("entry").path(), ""));
            }
            assert!(!pieces.is_empty());
            std::fs::write(&pieces[0], b"other bytes").expect("write");
        }),
        ("a whole log", &|f| {
            for log in of(f, "log-") {
                std::fs::remove_file(log).expect("remove");
            }
        }),
        // names that a volume did not keep: what is left says "a copy", and begins as an empty store
        ("all but its word", &|f| {
            for file in of(f, "") {
                if !file.ends_with("copy") {
                    std::fs::remove_file(file).expect("remove");
                }
            }
            std::fs::remove_dir_all(f.join("bytes")).expect("remove");
        }),
    ];
    for (what, hurt) in hurts {
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("old.db");
        copy_folder(first.parent().expect("a folder"), home.path());
        hurt(&folder_of(&path));
        // neither store is to be used before the move has looked
        assert!(before_it_is_used(&path).is_err(), "{what}");
        // also where the process ends just when the lost one is wiped: the folder says what it is at every moment
        // (an empty store has nothing to wipe: it is filled as it is)
        if !matches!(what, "nothing" | "all but its word") {
            assert!(!comes_to_its_end(&path, "it is made anew"), "{what}");
            assert!(folder_of(&path).join("copy").exists(), "{what}");
            assert!(before_it_is_used(&path).is_err(), "{what}");
        }
        let mut looked = 0;
        let done = move_store(&path, &How::default(), &mut |at| {
            looked += usize::from(at == At::Looking);
            ControlFlow::Continue(())
        });
        assert_eq!(
            done.unwrap_or_else(|e| panic!("{what}: {e}")),
            moved(&path),
            "{what}"
        );
        assert_eq!(looked, 1, "{what}: the host is told that it takes its time");
        assert_eq!(of_new(&path).await, before, "{what}");
        is_emptied(&path);
    }
}

/// The same where the new store was in use already. Its statements and bytes come back from the old file, which has all of them. That file stays from then on, for a record of
/// this device may be lost too, and nobody can say which: the new store can look whole at the next start.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_new_store_has_lost_comes_back_from_the_old_file() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let first = home.path().join("first").join("old.db");
    old_store_of(first.parent().expect("a folder"), FEW_ROWS).await;
    async fn held<D: FederationDirectory>(d: &D) -> std::collections::BTreeSet<Vec<u8>> {
        let page = d.edition2_statements_since(None, 1000).await;
        page.expect("the feed")
            .into_iter()
            .map(|s| s.bytes)
            .collect()
    }
    let statements = {
        let old = SqliteBackend::open(first.display().to_string()).await;
        held(&old.expect("open")).await
    };
    assert_eq!(statements.len() as u64, FEW_ROWS - 1);
    assert_eq!(moves(&first).expect("moved"), moved(&first));
    let tables = look(&first).expect("look").tables;
    let holds = |path: &Path| match moves(path).expect("the new store is in use") {
        Outcome::New {
            folder,
            old: OldFile::Holds(why),
        } => {
            assert_eq!(folder, folder_of(path));
            why
        }
        other => panic!("{other:?}"),
    };
    // (what was lost, what is said of it)
    for (what, said) in [
        ("some of it", "not whole"),
        ("all of it", "knows nothing of the statement"),
    ] {
        let path = home.path().join(what).join("old.db");
        copy_folder(
            first.parent().expect("a folder"),
            path.parent().expect("a folder"),
        );
        let folder = folder_of(&path);
        if what == "some of it" {
            // a statement in the middle does not read any more, and the bytes of a blob are others
            let log = folder.join("log-00000001");
            let mut hurt = std::fs::read(&log).expect("read");
            let end = hurt.iter().rposition(|b| *b != 0).expect("something");
            hurt[end / 2..end / 2 + 64].fill(0xA5);
            std::fs::write(&log, hurt).expect("write");
            let pieces = std::fs::read_dir(folder.join("bytes")).expect("list");
            let pieces =
                pieces.flat_map(|e| std::fs::read_dir(e.expect("entry").path()).expect("list"));
            let piece = pieces.last().expect("a blob").expect("entry").path();
            std::fs::write(&piece, b"other bytes").expect("write");
        } else {
            // without its files but one that says nothing, no open finds that it lost something: it begins as an empty one
            for file in std::fs::read_dir(&folder).expect("list") {
                let file = file.expect("entry").path();
                if file.is_file() && !file.ends_with("reserve") {
                    std::fs::remove_file(file).expect("remove");
                }
            }
            assert!(has_a_file(&folder), "it has no reserve");
        }
        let why = holds(&path);
        assert!(why.contains(said), "{what}: {why}");
        for start in 0..2 {
            let new = CegBackend::open(&folder).await.expect("open");
            assert!(
                matches!(new.news().old_file, OldFile::Holds(_)),
                "{what}, {start}"
            );
            assert!(
                held(&new).await == statements,
                "{what}: a statement is missing"
            );
            // the record that names some bytes is one of this device's, so behind a whole loss they are there and nobody asks for them
            for n in (0..some(FEW_ROWS)).filter(|_| what == "some of it") {
                let bytes = new.get_blob(&sha(&blob(n))).await.expect("read");
                assert!(bytes.is_some(), "{what}: the bytes of {n} are missing");
            }
            drop(new);
            let now = look(&path).expect("look").tables;
            assert_eq!(
                now, tables,
                "{what}, {start}: something went out of the old file"
            );
        }
    }
}

/// The row that is the `n`-th of this old store, and the one behind it, which names it as its target.
fn a_row_and_its_namer(path: &Path, n: i64) -> [RowId; 2] {
    let c = Connection::open(path).expect("open");
    let sql = "SELECT row_id FROM ceg_statements ORDER BY first_held_us LIMIT 1 OFFSET ?1";
    [n, n + 1].map(|n| {
        let row: Vec<u8> = c.query_row(sql, [n], |r| r.get(0)).expect("one");
        RowId(row.try_into().expect("an id"))
    })
}

/// **What is erased is gone from the old file too**, before the next start would have emptied it. What came after the move is in no old file, and its erasure leaves it alone.
#[tokio::test(flavor = "multi_thread")]
async fn an_erasure_empties_the_old_file_first() {
    ask_few();
    for erases in ["a row", "bytes"] {
        let home = tempfile::tempdir().expect("tempdir");
        let path = old_store_of(home.path(), 12).await;
        let (of_old, bytes) = (a_row_and_its_namer(&path, 3), blob(0));
        // the open moves it, and the store holds the old file from then on
        let new = CegBackend::open(folder_of(&path))
            .await
            .expect("it is moved");
        assert_eq!(new.news().old_file, OldFile::Whole);
        assert!(new.news().is_well(), "{:?}", new.news());
        let has = || {
            let old = std::fs::read(&path).unwrap_or_default();
            old.windows(WORD.len()).any(|w| w == WORD)
        };
        assert!(has(), "{erases}");
        let drops = |[row, namer]: [RowId; 2]| {
            let new = &new;
            async move { new.drop_erased_row(&row, &namer, "{}").await }
        };
        let later = decode_statement(&statement(99, None)).expect("decode");
        let namer = decode_statement(&statement(100, Some(later.row_id))).expect("decode");
        for row in [&later, &namer] {
            assert!(new.put_edition2_statement(row).await.expect("put"));
        }
        let dropped = drops([later.row_id, namer.row_id]).await;
        assert_eq!(dropped.expect("dropped"), 1);
        assert!(
            new.news().old_file == OldFile::Whole && has(),
            "{erases}: it was emptied for what is not in it"
        );
        match erases {
            "a row" => assert_eq!(drops(of_old).await.expect("dropped"), 1),
            _ => assert!(new.delete_blob(&sha(&bytes)).await.expect("deleted")),
        }
        assert!(!has(), "{erases}: it is in the old file");
        assert_eq!(new.news().old_file, OldFile::Empty, "{erases}");
        let after = answers(&new).await;
        drop(new);
        starts_again(&path);
        assert_eq!(of_new(&path).await, after, "{erases}");
    }
}

/// Where the old file cannot be emptied now, nothing that is in it is erased: nobody is told that something is gone that is not. And one that was open elsewhere at the start is
/// taken at the first erasure.
#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_go_from_the_old_file_is_not_erased() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    let [row, namer] = a_row_and_its_namer(&path, 3);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    let reader = Connection::open(&path).expect("open");
    let _: i64 = reader
        .query_row("SELECT count(*) FROM ceg_statements", [], |r| r.get(0))
        .expect("read");
    let new = CegBackend::open(folder_of(&path)).await.expect("it opens");
    let holds = |new: &CegBackend| matches!(new.news().old_file, OldFile::Holds(_));
    assert!(holds(&new));
    let refused = new
        .drop_erased_row(&row, &namer, "{}")
        .await
        .expect_err("it is there still");
    assert!(
        refused.to_string().contains("cannot be erased yet"),
        "{refused}"
    );
    assert!(!new.edition2_voices(&row).await.expect("voices").is_empty());
    assert!(holds(&new) && is_in(home.path(), WORD));
    drop(reader);
    let dropped = new.drop_erased_row(&row, &namer, "{}").await;
    assert_eq!(dropped.expect("dropped"), 1);
    assert_eq!(new.news().old_file, OldFile::Empty);
    drop(new);
    starts_again(&path);

    // a damaged file stops no erasure: nobody can take anything out of it, and the host is told
    let path = old_store_of(&home.path().join("second"), 12).await;
    let [row, namer] = a_row_and_its_namer(&path, 3);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    let mut hurt = std::fs::read(&path).expect("read");
    hurt[..100].fill(0xA5);
    std::fs::write(&path, &hurt).expect("write");
    let new = CegBackend::open(folder_of(&path)).await.expect("it opens");
    let dropped = new.drop_erased_row(&row, &namer, "{}").await;
    assert_eq!(dropped.expect("dropped"), 1);
    match new.news().old_file {
        OldFile::Holds(why) => assert!(why.contains("Remove the file"), "{why}"),
        other => panic!("{other:?}"),
    }
}

fn has_a_file(folder: &Path) -> bool {
    let mut all = std::fs::read_dir(folder).expect("list");
    all.any(|e| e.expect("entry").path().is_file())
}

/// A volume that says that it does not keep syncs. SQLite wrote there too, and the old file keeps all until the next start has read the new store. A rehearsal says that nothing
/// is sure to be gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_volume_without_syncs() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    let before = of_old(&path).await;
    let name = folder_of(&path).display().to_string();
    let disk = SimFiles::new().says_best_effort();
    put_disk(&name, &disk);
    match rehearse(&path, &mut go).expect("rehearsed") {
        Outcome::Rehearsed { wiped_for_good, .. } => assert!(!wiped_for_good),
        other => panic!("{other:?}"),
    }
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    starts_again(&path);
    assert_eq!(of_new(&path).await, before);
    take_disk(&name);
}

/// The mark is one line in the old store. Where SQLite does not take it the old store stays in use, and no copy stays beside it.
#[tokio::test(flavor = "multi_thread")]
async fn a_mark_that_is_not_written_leaves_the_old_store() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    let before = of_old(&path).await;
    let trigger =
        "CREATE TRIGGER no_mark BEFORE INSERT ON refinery_schema_history WHEN new.version = 9000 \
                   BEGIN SELECT RAISE(ABORT, 'no'); END";
    Connection::open(&path)
        .expect("open")
        .execute_batch(trigger)
        .expect("a trigger");
    assert!(matches!(moves(&path), Err(Refused::Sqlite(_))));
    assert!(!is_in(&folder_of(&path), WORD), "the copy is left");
    assert_eq!(of_old(&path).await, before);
    Connection::open(&path)
        .expect("open")
        .execute_batch("DROP TRIGGER no_mark")
        .expect("gone");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
}

/// A file as SQLite's own addresses name it, on Windows too.
fn as_address(path: &Path) -> String {
    let path = path.display().to_string().replace('\\', "/");
    let root = if path.starts_with('/') { "" } else { "/" };
    format!("file://{root}{path}?cache=private")
}

/// By whichever door the old store is opened again, a copy that was left unfinished goes first: what is erased from now on must not stay in it.
#[tokio::test(flavor = "multi_thread")]
async fn every_door_of_the_old_store_wipes_a_copy() {
    use ciris_persist::federation::sqlite_open::FederationDirectorySqlite;
    use ciris_persist::outbound::sqlite_open::EdgeOutboundQueueSqlite;
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), FEW_ROWS).await;
    let address = as_address(&path);
    for door in ["directory", "queue", "backend", "address", "alone"] {
        let stopped = move_store(&path, &How::default(), &mut |_| ControlFlow::Break(()));
        assert!(
            matches!(stopped, Err(Refused::Stopped)),
            "{door}: {stopped:?}"
        );
        assert!(is_in(&folder_of(&path), WORD), "{door}: there is no copy");
        let opened = match door {
            "directory" => FederationDirectorySqlite::open(&path).await.map(drop),
            "queue" => EdgeOutboundQueueSqlite::open(&path).await.map(drop),
            "backend" => SqliteBackend::open(path.display().to_string())
                .await
                .map(drop),
            "address" => SqliteBackend::open(&*address).await.map(drop),
            // as a host opens it that has the file for itself
            _ => {
                let alone = HostStoreProfile::SingleProcess;
                let path = path.display().to_string();
                SqliteBackend::open_on_host(path, alone).await.map(drop)
            }
        };
        opened.unwrap_or_else(|e| panic!("{door}: {e}"));
        assert!(!is_in(&folder_of(&path), WORD), "{door}: the copy is left");
    }
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    for door in [address, path.display().to_string()] {
        let opened = SqliteBackend::open(&*door).await.err().expect("refused");
        assert!(
            opened.to_string().contains("a move of this store"),
            "{opened}"
        );
    }
}

/// **A host calls nothing**: whoever opens the folder beside an old store gets that store, moved there first. In one process it is moved once, and the next start empties the old
/// file, whoever opens the store how often before that.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_moves_the_store_beside_it() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    let before = of_old(&path).await;
    let folder = folder_of(&path);
    let signer = || {
        Arc::new(ciris_persist::signing::LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]),
            "a-node".into(),
            None,
            None,
        ))
    };
    let address = format!("ceg://{}", folder.display());
    let opens = || ciris_persist::Engine::with_signer_pre_genesis(signer(), &address);
    // two at once, as the two engines of an app
    let (a, b) = tokio::join!(opens(), opens());
    let (a, b) = (a.expect("it is moved"), b.expect("the same store"));
    let old = || {
        let bytes = std::fs::read(&path).unwrap_or_default();
        bytes.windows(WORD.len()).any(|w| w == WORD)
    };
    for engine in [&a, &b] {
        let news = engine.store_news().expect("it is this store");
        assert_eq!(news.old_file, OldFile::Whole);
    }
    assert!(old(), "it was emptied too early");
    assert!(ciris_persist::store::moving::under_way().is_none());
    // a third one, and whatever stands behind the name
    let c = CegBackend::open(format!("{}/", folder.display()))
        .await
        .expect("the same store");
    assert!(answers(&c).await.len() >= before.len());
    assert!(old(), "it was emptied too early");
    drop((a, b, c));
    // the next start
    let next = CegBackend::open(&folder).await.expect("it opens");
    assert_eq!(next.news().old_file, OldFile::Empty);
    is_emptied(&path);
    drop(next);

    // another name, or no old store: a new one
    for name in ["new.ceg", "a-folder", ".ceg"] {
        let new = CegBackend::open(home.path().join(name)).await.expect(name);
        assert!(
            new.edition2_statements_since(None, 1)
                .await
                .expect("the feed")
                .is_empty(),
            "{name}"
        );
        assert_eq!(new.news().old_file, OldFile::Empty, "{name}");
    }
}

/// Two that start at once: what a start saw before it held the old file is not believed any more once it does.
#[tokio::test(flavor = "multi_thread")]
async fn somebody_moves_it_in_between() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    let before = of_old(&path).await;
    let in_between = |work: fn(&Path)| {
        let (path, mut first) = (path.clone(), true);
        at_each_point(move |name| {
            if name == "nobody holds it yet" && std::mem::take(&mut first) {
                let path = path.clone();
                std::thread::spawn(move || work(&path))
                    .join()
                    .expect("the other one");
            }
        });
    };
    // the other one is stopped, and this one has the copy that it left
    in_between(|path| {
        let stopped = move_store(path, &How::default(), &mut |_| ControlFlow::Break(()));
        assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
    });
    let rehearse = How {
        rehearse: true,
        ..How::default()
    };
    let done = move_store(&path, &rehearse, &mut go);
    assert!(matches!(done, Ok(Outcome::Rehearsed { .. })), "{done:?}");
    // the other one comes to its end
    in_between(|path| assert_eq!(moves(path).expect("moved"), moved(path)));
    let done = moves(&path);
    at_each_point(|_| ());
    // so this one is the next start
    assert_eq!(done.expect("it is in use"), emptied(&path));
    assert_eq!(of_new(&path).await, before);

    // and whoever is about to use the old store again finds that it is no more
    let path = old_store_of(&home.path().join("second"), 12).await;
    let before = of_old(&path).await;
    let stopped = move_store(&path, &How::default(), &mut |_| ControlFlow::Break(()));
    assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
    let (other, mut first) = (path.clone(), true);
    at_each_point(move |name| {
        if name == "nobody holds it yet" && std::mem::take(&mut first) {
            let path = other.clone();
            let moves_it = move || assert_eq!(moves(&path).expect("moved"), moved(&path));
            std::thread::spawn(moves_it).join().expect("the other one");
        }
    });
    let used = before_it_is_used(&path);
    at_each_point(|_| ());
    assert!(matches!(used, Err(Refused::Unclear(_))), "{used:?}");
    assert_eq!(of_new(&path).await, before, "nothing of it was wiped");
}

/// What is not there is not always gone: a link whose volume is not there yet is no new node. And a file has one folder, by whatever name it is opened.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_leads_nowhere_is_no_new_node() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let (card, app) = (home.path().join("card"), home.path().join("app"));
    std::fs::create_dir(&card).expect("a folder");
    std::fs::create_dir(&app).expect("a folder");
    let path = old_store_of(&card, 12).await;
    let before = of_old(&path).await;
    let link = app.join("store.db");
    std::os::unix::fs::symlink("../card/old.db", &link).expect("a link");
    assert_eq!(folder_of(&link), app.join("../card/old.db.ceg"));
    let away = home.path().join("away");
    std::fs::rename(&card, &away).expect("away");
    assert!(matches!(moves(&link), Err(Refused::Unclear(_))));
    std::fs::rename(&away, &card).expect("back");
    // a copy that was begun by one name goes when the file is used by the other
    let stopped = move_store(&link, &How::default(), &mut |_| ControlFlow::Break(()));
    assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
    assert!(is_in(&card.join("old.db.ceg"), WORD));
    assert_eq!(of_old(&path).await, before);
    assert!(!is_in(&card.join("old.db.ceg"), WORD));
    assert!(matches!(moves(&link), Ok(Outcome::New { .. })));
    assert_eq!(of_new(&path).await, before);
    assert!(SqliteBackend::open(link.display().to_string())
        .await
        .is_err());
    // a folder that somebody may not look into, or a folder of that name, is no "gone" either
    assert!(matches!(moves(&card), Err(Refused::Unclear(_))));
}

/// A power cut can bring back files of a copy that was wiped, each of them empty. They are no store in use, and close no old one.
#[tokio::test(flavor = "multi_thread")]
async fn empty_files_of_a_wiped_copy_are_nothing() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    let before = of_old(&path).await;
    let folder = folder_of(&path);
    std::fs::create_dir(&folder).expect("a folder");
    for name in ["log-00000001", "own-00000001", "index", "confirmed"] {
        std::fs::write(folder.join(name), b"").expect("a file");
    }
    before_it_is_used(&path).expect("nothing in the way");
    assert_eq!(of_old(&path).await, before);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert_eq!(of_new(&path).await, before);
}

/// The bytes of blobs go out of the old file a few at a time, so that what is written for it stays small: each page that goes is zeros in the write-ahead file first.
#[tokio::test(flavor = "multi_thread")]
async fn long_lines_go_a_few_at_a_time() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store_of(home.path(), 12).await;
    let mut c = Connection::open(&path).expect("open");
    let tx = c.transaction().expect("begin");
    for n in 0..40_u64 {
        let bytes = [&vec![n as u8; 1 << 20][..], &n.to_be_bytes()].concat();
        tx.execute(
            "INSERT INTO federation_blobs (sha256, storage_kind, bytes_inline, size_bytes) VALUES (?1, 'inline', ?2, ?3)",
            (&sha(&bytes)[..], &bytes, bytes.len() as i64),
        )
        .expect("a blob");
    }
    tx.commit().expect("commit");
    drop(c);
    let (longest, wal) = (
        Arc::new(AtomicU64::new(0)),
        format!("{}-wal", path.display()),
    );
    let seen = longest.clone();
    at_each_point(move |name| {
        if name == "the write-ahead file is zeros" {
            let len = std::fs::metadata(&wal).expect("it is there").len();
            seen.fetch_max(len, Relaxed);
        }
    });
    let (first, next) = (moves(&path), moves(&path));
    at_each_point(|_| ());
    assert_eq!(first.expect("moved"), moved(&path));
    assert_eq!(next.expect("it is in use"), emptied(&path));
    is_emptied(&path);
    let longest = longest.load(Relaxed);
    assert!((1 << 20..10 << 20).contains(&longest), "{longest}");
}

/// Too little room at the start, and a disk that becomes full at any point. The old store stays in use, and nothing of the copy is left.
#[tokio::test(flavor = "multi_thread")]
async fn a_disk_with_too_little_room() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    let name = folder_of(&path).display().to_string();
    let need = look(&path).expect("look").need;

    let small = SimFiles::new();
    small.set_free(Some(need - 1));
    put_disk(&name, &small);
    match moves(&path) {
        Err(Refused::Stops(l)) => assert_eq!(l.stops, [Stop::NoRoom]),
        other => panic!("{other:?}"),
    }
    assert_eq!(small.operations(), 0, "something was written");

    // somebody else fills it meanwhile
    let mut full = 0;
    for free in (0u64..5).map(|n| n * 300_000).chain([10, 5_000, 70_000]) {
        let disk = SimFiles::new();
        // a little more than it needs, or so much that whoever fills it is somebody else
        let (little, much) = (need + need / 2, 10 * need);
        let had = if full % 2 == 0 { little } else { much };
        disk.set_free(Some(had));
        put_disk(&name, &disk);
        let on = disk.clone();
        let mut first = true;
        at_each_point(move |name| {
            // behind the first batch, and not before the room is looked at
            if name.is_empty() && std::mem::take(&mut first) {
                on.set_free(Some(free));
            }
        });
        let again = How {
            again: true,
            ..How::default()
        };
        let done = move_store(&path, &again, &mut go);
        at_each_point(|_| ());
        assert!(matches!(done, Err(Refused::Full)), "{free}: {done:?}");
        full += 1;
        // the next start does not fill the disk once more with as little free as before
        let note = PathBuf::from(format!("{}.ceg-full", path.display()));
        assert_eq!(note.exists(), had == little, "{free}");
        disk.set_free(Some(had + 15_000_000));
        if had == little {
            match moves(&path) {
                Err(Refused::Stops(l)) => assert_eq!(l.stops, [Stop::NoRoom], "{free}"),
                other => panic!("{free}: {other:?}"),
            }
            disk.set_free(Some(had + 17_000_000));
        }
        // and with more it tries, and forgets what was
        let rehearse = How {
            rehearse: true,
            ..How::default()
        };
        let done = move_store(&path, &rehearse, &mut go);
        assert!(
            matches!(done, Ok(Outcome::Rehearsed { .. })),
            "{free}: {done:?}"
        );
        assert!(!note.exists(), "{free}");
        assert!(disk.disk().0.is_empty(), "{free}: the copy is left");
        assert_eq!(of_old(&path).await, before, "{free}");
    }
    assert_eq!(full, 8);
    // full just after the mark: the old store is in use no more, and the host is not told that it is
    let disk = SimFiles::new();
    put_disk(&name, &disk);
    let on = disk.clone();
    at_each_point(move |at| {
        if at == "after the mark" {
            on.set_free(Some(0));
        }
    });
    let done = moves(&path);
    at_each_point(|_| ());
    match done {
        Err(Refused::AfterTheChange(why)) => assert!(matches!(*why, Refused::Full), "{why}"),
        other => panic!("{other:?}"),
    }
    let l = look(&path).expect("look");
    assert_eq!(l.stops, [Stop::Moved]);
    assert!(
        before_it_is_used(&path).is_err(),
        "the old store is given out"
    );
    // With room again the next call does the rest. The old file was emptied at once, to make room for the word that the new store is in use
    disk.set_free(None);
    assert_eq!(moves(&path).expect("moved"), emptied(&path));
    assert_eq!(of_new(&path).await, before);
    take_disk(&name);
}

/// Makes a store of `CIRIS_MOVE_ROWS` statements in the folder `CIRIS_MOVE_IN`, for `design/ceg-store/step4/measure/phone.sh`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "it makes a store for a measurement"]
async fn make() {
    let folder = std::env::var("CIRIS_MOVE_IN").expect("a folder");
    let rows = std::env::var("CIRIS_MOVE_ROWS")
        .expect("how many")
        .parse()
        .expect("a number");
    old_store_of(Path::new(&folder), rows).await;
}

/// Moves the store in `CIRIS_MOVE_IN` and says how long each part took and how much memory was used at most.
#[test]
#[ignore = "a measurement"]
fn moves_it_and_says_how_long() {
    let path = PathBuf::from(std::env::var("CIRIS_MOVE_IN").expect("a folder")).join("old.db");
    let need = look(&path).expect("look").need;
    println!("the room asked for: {} MB", need / 1_000_000);
    let begun = std::time::Instant::now();
    let mut last = String::new();
    let done = move_store(&path, &How::default(), &mut |at| {
        let part = format!("{at:?}")
            .split('(')
            .next()
            .expect("a name")
            .to_owned();
        if part != last {
            println!("{:>8.2} s  {at:?}", begun.elapsed().as_secs_f64());
            last = part;
        }
        ControlFlow::Continue(())
    });
    println!(
        "{:>8.2} s  {}",
        begun.elapsed().as_secs_f64(),
        match &done {
            Ok(_) => "moved".to_owned(),
            Err(e) => format!("refused: {e}"),
        }
    );
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .filter(|l| l.starts_with("VmHWM"))
        .for_each(|l| println!("{l}"));
}

/// Run by [`a_kill_at_every_step`] in a process of its own.
#[test]
#[ignore = "a child of another test"]
fn child() {
    let path = std::env::var("CIRIS_MOVE_CHILD").expect("called by its parent");
    let path = Path::new(&path);
    let how = How {
        rehearse: std::env::var("CIRIS_MOVE_REHEARSE").is_ok(),
        ..How::default()
    };
    match move_store(path, &how, &mut go).expect("moved") {
        Outcome::Rehearsed { .. } if how.rehearse => {}
        // the first start, or the next one
        done => assert!([moved(path), emptied(path)].contains(&done), "{done:?}"),
    }
}

/// The process is killed from outside, at any time. The tries are spread over the time that the first start takes, which moves the store, and over that of the next one,
/// which empties the old file.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_from_outside() {
    ask_few();
    const TRIES: u32 = 15;
    let home = tempfile::tempdir().expect("tempdir");
    let first = old_store_of(home.path(), FEW_ROWS).await;
    let before = of_old(&first).await;
    let (whole, marked) = (home.path().join("whole"), home.path().join("marked"));
    for folder in [&whole, &marked] {
        std::fs::create_dir(folder).expect("a folder");
        std::fs::copy(&first, folder.join("old.db")).expect("copy");
    }
    let path = marked.join("old.db");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    let begin = |from: &Path, home: &Path| {
        copy_folder(from, home);
        let path = home.join("old.db");
        let child = Command::new(std::env::current_exe().expect("this program"))
            .args(["--ignored", "--exact", "child"])
            .env("CIRIS_MOVE_CHILD", &path)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("a child");
        (path, child)
    };
    let (mut in_old, mut in_new, mut ended) = (0, 0, 0);
    for from in [&whole, &marked] {
        let takes = {
            let home = tempfile::tempdir().expect("tempdir");
            let begun = std::time::Instant::now();
            assert!(begin(from, home.path()).1.wait().expect("ended").success());
            begun.elapsed()
        };
        for n in 0..TRIES {
            let home = tempfile::tempdir().expect("tempdir");
            let (path, mut child) = begin(from, home.path());
            std::thread::sleep(takes * n / TRIES);
            child.kill().expect("kill");
            if child.wait().expect("ended").success() {
                ended += 1;
            } else if says_moved(&path) {
                in_new += 1;
            } else {
                in_old += 1;
                if n % 2 == 0 {
                    before_it_is_used(&path).expect("the old store is in use");
                    assert_eq!(of_old(&path).await, before, "try {n}");
                }
            }
            let done = moves(&path).expect("it goes on");
            assert!(
                [moved(&path), emptied(&path)].contains(&done),
                "try {n}: {done:?}"
            );
            starts_again(&path);
            assert_eq!(of_new(&path).await, before, "try {n}");
        }
    }
    println!("{in_old} killed before the mark, {in_new} behind it, {ended} had ended");
    assert!(in_old > 5 && in_new > 5, "{in_old}, {in_new}");
}

enum Op {
    Write(usize, Vec<u8>),
    Cut(usize),
}

#[derive(Clone, Default)]
struct OnDisk {
    /// What a power cut cannot take.
    safe: Arc<Vec<u8>>,
    /// Indexes of what was written since.
    pending: Vec<usize>,
    synced: bool,
}

/// Apply one operation. Torn: some of its sectors only.
fn apply(img: &mut Vec<u8>, op: &Op, torn: Option<&mut Rng>) {
    let (from, bytes) = match op {
        Op::Cut(len) => return img.resize(*len, 0),
        Op::Write(at, bytes) => (*at, bytes),
    };
    if img.len() < from + bytes.len() {
        img.resize(from + bytes.len(), 0);
    }
    let Some(rng) = torn else {
        return img[from..from + bytes.len()].copy_from_slice(bytes);
    };
    for (n, part) in bytes.chunks(512).enumerate() {
        if rng.next() % 2 == 0 {
            img[from + n * 512..][..part.len()].copy_from_slice(part);
        }
    }
}

/// **The power goes at operations all along on the real files of both stores**, SQLite's too. What a move did to them was written down by
/// `design/ceg-store/bench/trace.c`; `design/ceg-store/step4/measure/power_cuts.sh` runs both. A new, renamed or deleted name counts as safe at once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "it needs the record of a move"]
async fn power_cuts_in_all_files() {
    ask_few();
    let var = |name: &str| std::env::var(name).expect(name);
    let first = PathBuf::from(var("CIRIS_MOVE_IN")).join("old.db");
    let every: usize = var("CIRIS_MOVE_EVERY").parse().expect("a number");
    let trace = std::fs::read(var("CIRIS_MOVE_TRACE")).expect("the record");
    let (mut disk, mut names) = (
        std::collections::BTreeMap::<String, OnDisk>::new(),
        Vec::<String>::new(),
    );
    // as a killed node left it, before anybody opens it
    for name in ["/old.db", "/old.db-wal"] {
        let bytes = std::fs::read(first.with_file_name(&name[1..])).expect("read");
        assert!(!bytes.is_empty(), "{name}");
        disk.insert(
            name.into(),
            OnDisk {
                safe: Arc::new(bytes),
                pending: vec![],
                synced: true,
            },
        );
    }
    let before = of_old(&first).await;
    let (mut ops, mut disks, mut p, mut n) = (vec![], vec![], 0, 0);
    while p < trace.len() {
        let num = |at: usize, len: usize| {
            let mut b = [0; 8];
            b[..len].copy_from_slice(&trace[p + at..][..len]);
            u64::from_le_bytes(b) as usize
        };
        let (op, file, off, len) = (trace[p], num(1, 4), num(5, 8), num(13, 8));
        p += 21;
        let data = match op {
            b'w' | b'n' | b'm' => &trace[p..p + len],
            _ => &[],
        };
        p += data.len();
        match op {
            b'n' => names.push(String::from_utf8(data.to_vec()).expect("a name")),
            b'm' => {}
            b'r' => {
                let moved = disk.remove(&names[file]).unwrap_or_default();
                disk.insert(names[off].clone(), moved);
            }
            b'd' => drop(disk.remove(&names[file])),
            b's' => {
                let f = disk.entry(names[file].clone()).or_default();
                let pending = std::mem::take(&mut f.pending);
                pending
                    .iter()
                    .for_each(|o| apply(Arc::make_mut(&mut f.safe), &ops[*o], None));
                f.synced = true;
            }
            b'w' | b't' => {
                disk.entry(names[file].clone())
                    .or_default()
                    .pending
                    .push(ops.len());
                ops.push(if op == b'w' {
                    Op::Write(off, data.to_vec())
                } else {
                    Op::Cut(len)
                });
            }
            other => panic!("an unknown record {other}"),
        }
        if !matches!(op, b'n' | b'm') {
            n += 1;
            if n % every == 0 {
                disks.push((n, disk.clone()));
            }
        }
    }
    println!("{} cuts at {n} operations", disks.len());
    let ops = Arc::new(ops);
    let part = disks.len().div_ceil(4);
    let mut tasks = vec![];
    while !disks.is_empty() {
        let part = disks.split_off(disks.len().saturating_sub(part));
        let (ops, before) = (ops.clone(), before.clone());
        tasks.push(tokio::spawn(async move {
            let mut marked = 0;
            for (n, disk) in part {
                // nothing of what was not safe, all of it, some of it and torn, or the newest alone
                let variant = n / every % 6;
                let mut rng = Rng(n as u64);
                let home = tempfile::tempdir().expect("tempdir");
                for (name, f) in disk.iter().filter(|(_, f)| variant != 0 || f.synced) {
                    let mut img = f.safe.to_vec();
                    for o in &f.pending {
                        match (variant, rng.next() % 4) {
                            (0, _) => {}
                            // a disk writes in any order: only the newest arrived
                            (5, _) => {
                                if Some(o) == f.pending.last() {
                                    apply(&mut img, &ops[*o], None);
                                }
                            }
                            (1, _) | (_, 0 | 1) => apply(&mut img, &ops[*o], None),
                            (_, 2) => apply(&mut img, &ops[*o], Some(&mut rng)),
                            _ => {}
                        }
                    }
                    let at = home.path().join(name.trim_start_matches('/'));
                    std::fs::create_dir_all(at.parent().expect("a folder")).expect("make");
                    std::fs::write(at, img).expect("write");
                }
                let path = home.path().join("old.db");
                let what = format!("after {n}, kind {variant}");
                let l = look(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                if l.stops.contains(&Stop::Moved) {
                    marked += 1;
                } else if n / every % 4 != 3 {
                    before_it_is_used(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                    assert_eq!(of_old(&path).await, before, "{what}");
                }
                let done = moves(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert!(
                    [moved(&path), emptied(&path)].contains(&done),
                    "{what}: {done:?}"
                );
                starts_again(&path);
                assert_eq!(of_new(&path).await, before, "{what}");
            }
            marked
        }));
    }
    let mut marked = 0;
    for t in tasks {
        marked += t.await.expect("a part");
    }
    println!("{marked} of them behind the mark");
}

/// Just before the file is made small: every page that was free is full of zeros. Later nobody can see it, for the pages have left the file, and
/// what was in them stays on the disk. So the word must be gone from the file here already.
fn no_page_is_free(path: &Path) -> bool {
    let c = Connection::open(path).expect("open");
    let number = |sql: &str| {
        c.query_row(sql, [], |r| r.get::<_, i64>(0))
            .expect("a number")
    };
    let filled = number("SELECT count(*) FROM sqlite_master WHERE name = 'moved_zeros'") == 1
        && number("PRAGMA freelist_count") == 0;
    drop(c);
    if filled {
        let bytes = std::fs::read(path).expect("read");
        assert!(
            !bytes.windows(WORD.len()).any(|w| w == WORD),
            "a free page has a text"
        );
    }
    filled
}

/// A copy of this folder and all in it.
fn copy_folder(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a folder");
    for e in std::fs::read_dir(from).expect("list") {
        let e = e.expect("entry").path();
        let to = to.join(e.file_name().expect("a name"));
        if e.is_dir() {
            copy_folder(&e, &to);
        } else {
            std::fs::copy(e, to).expect("copy");
        }
    }
}

/// Move this store in a process of its own, which ends itself at this step, by its number or its name. Whether it came to its end before.
fn comes_to_its_end(path: &Path, step: impl std::fmt::Display) -> bool {
    let ended = Command::new(std::env::current_exe().expect("this program"))
        .args(["--ignored", "--exact", "child"])
        .env("CIRIS_MOVE_CHILD", path)
        .env("CIRIS_MOVE_DIES_AT", step.to_string())
        .output()
        .expect("a child");
    let said = String::from_utf8_lossy(&ended.stdout).into_owned();
    assert!(!said.contains("FAILED"), "{step}: {said}");
    ended.status.success()
}

fn says_moved(path: &Path) -> bool {
    let l = look(path).expect("look");
    l.stops.contains(&Stop::Moved)
}

/// The process ends itself at each step in turn. Then exactly one store is in use, it has every answer, and the next start goes on.
///
/// First each step of the start that moves the store, from the whole old one. Then each step of the next start, which empties the old file, from what the first one left. Of
/// those the ordinary run takes every third, and all of them with `CIRIS_MOVE_CUTS=all`.
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_at_every_step() {
    ask_few();
    let home = tempfile::tempdir().expect("tempdir");
    let first = old_store_of(home.path(), FEW_ROWS).await;
    old_free_pages(&first);
    let before = of_old(&first).await;
    let workers = 4;
    let behind_the_mark = Arc::new(AtomicUsize::new(0));
    let to_its_end = (0..workers).map(|w| {
        let (first, before) = (first.clone(), before.clone());
        let behind_the_mark = behind_the_mark.clone();
        tokio::spawn(async move {
            let mut n = w + 1;
            loop {
                let home = tempfile::tempdir().expect("tempdir");
                let path = home.path().join("old.db");
                std::fs::copy(&first, &path).expect("copy");
                if comes_to_its_end(&path, n) {
                    return n;
                }
                let is_marked = says_moved(&path);
                behind_the_mark.fetch_add(usize::from(is_marked), Relaxed);
                if n % 2 == 0 && !is_marked {
                    // the old store is used first
                    before_it_is_used(&path).expect("used");
                    assert!(
                        !is_in(&folder_of(&path), WORD),
                        "step {n}: the copy has texts"
                    );
                    assert_eq!(of_old(&path).await, before, "step {n}");
                }
                let (done, again) = moves_on(&path);
                let done = done.expect("it goes on");
                // the last steps are behind the word for it in the new store: then this is the next start
                assert!(
                    [moved(&path), emptied(&path)].contains(&done),
                    "step {n}: {done:?}"
                );
                assert!(!again, "step {n}: it threw away what was done");
                starts_again(&path);
                assert_eq!(of_new(&path).await, before, "step {n}");
                n += workers;
            }
        })
    });
    let mut first_steps = usize::MAX;
    for w in to_its_end.collect::<Vec<_>>() {
        first_steps = first_steps.min(w.await.expect("a worker"));
    }
    let behind_the_mark = behind_the_mark.load(Relaxed);
    assert!(
        behind_the_mark > 0,
        "no kill between the mark and the word for it"
    );
    let left = tempfile::tempdir().expect("tempdir");
    std::fs::copy(&first, left.path().join("old.db")).expect("copy");
    assert!(comes_to_its_end(
        &left.path().join("old.db"),
        "no such step"
    ));
    let marked = left.path().to_owned();

    let every = if every_cut() { 1 } else { 3 };
    let behind_it = (0..workers).map(|w| {
        let (marked, before) = (marked.clone(), before.clone());
        tokio::spawn(async move {
            let mut n = every * w + 1;
            loop {
                let home = tempfile::tempdir().expect("tempdir");
                let path = home.path().join("old.db");
                copy_folder(&marked, home.path());
                if comes_to_its_end(&path, n) {
                    return n;
                }
                assert!(says_moved(&path), "step {n}");
                starts_again(&path);
                assert_eq!(of_new(&path).await, before, "step {n}");
                n += every * workers;
            }
        })
    });
    let mut steps = usize::MAX;
    for w in behind_it.collect::<Vec<_>>() {
        steps = steps.min(w.await.expect("a worker"));
    }
    println!(
        "{} kills at the first start, {behind_the_mark} of them behind the mark, and {} of {} at the next",
        first_steps - 1,
        (steps - 1) / every,
        steps - 1
    );
    // and at the moment when every free page is filled with zeros, which no third step has to meet
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("old.db");
    copy_folder(&marked, home.path());
    assert!(!comes_to_its_end(&path, "no page is free"));
    assert!(no_page_is_free(&path), "the free pages were not filled");
    starts_again(&path);
    assert_eq!(of_new(&path).await, before);
    assert!(first_steps > 5 && steps > 20, "{first_steps} {steps}");
}
