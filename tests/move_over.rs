//! Moving an SQLite store over (CIRISPersist#1389, step 4): which store is in use, the copy, the mark, the emptying, and a kill at every step.
#![cfg(all(feature = "ceg-under-test", feature = "host"))]

use ceg_store::sim::{Disk, Rng, SimFiles};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::receipts::with_receipts;
use ciris_persist::federation::edition2::store::put_row_sqlite;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::store::ceg::on_sim::{put_disk, take_disk};
use ciris_persist::store::moving::look::{look, Left, Stop, Uses};
use ciris_persist::store::moving::over::{
    at_each_point, before_it_is_used, folder_of, move_store, move_store_async, At, Broken, How,
    Kind, Outcome, Refused,
};
use ciris_persist::store::moving::tables::Group;
use ciris_persist::store::{
    ceg::{CegBackend, Signal},
    sqlite::SqliteBackend,
    Backend,
};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement};
use rusqlite::Connection;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

/// Is in the bytes of each statement.
const WORD: &[u8] = b"SOMEBODYS-WORDS";
/// Three batches, the last one not full.
const ROWS: u64 = 600;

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
    let k = (n % 3) as u8;
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[k + 1; 32], &[k + 9; 32]);
    let mut p = vec![
        (t("asserted_at"), Value::Uint(1_000 + n)),
        (t("author"), t("me")),
        (t("words"), Value::Bytes(WORD.repeat(8))),
    ];
    if let Some(before) = before {
        p.push((
            t("refs"),
            Value::Map(vec![(t("target"), row_ref(&before.0))]),
        ));
    }
    let family = ["chat:a", "chat:b"][n as usize % 2];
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
    path
}

/// What a store answers: the feed with its cursors, and each row by several ways.
async fn answers(d: &dyn FederationDirectory) -> Vec<String> {
    let mut out = vec![];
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

fn moved(path: &Path) -> Outcome {
    Outcome::New {
        folder: folder_of(path),
        old_still_holds: None,
        left: vec![],
    }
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
    let l = look(&killed, &Uses::default()).expect("look");
    assert_eq!(l.beside_bytes, [wal.len() as u64, 45_000]);
    assert!(l.to_string().contains("beside it -shm, 45000 bytes"), "{l}");
    let how = How {
        rehearse: true,
        ..How::default()
    };
    let zeros = the_wal_is_zeros_before_it_is_cut(&killed);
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
    let l = look(&killed, &Uses::default()).expect("look");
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
    let zeros = the_wal_is_zeros_before_it_is_cut(&path);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    at_each_point(|_| ());
    // the mark, and each step of the emptying that writes
    assert!(zeros.load(Relaxed) > 10);
    assert_eq!(of_new(&path).await, before);
    is_emptied(&path);
    // a reader after a power cut can leave a piece of its memory there
    let shm = PathBuf::from(format!("{}-shm", path.display()));
    std::fs::write(&shm, WORD.repeat(3000)).expect("write");
    // it is said again, and changes nothing
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert_eq!(of_new(&path).await, before);
    assert!(!shm.exists(), "it is still there");
    // the release that it follows does not take the old file for a new node
    let old = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    let said = old.run_migrations().await.expect_err("refused").to_string();
    assert!(said.contains("moved_to_the_ceg_store"), "{said}");
    drop(old);
    // and without the old file the new store is in use
    std::fs::remove_file(&path).expect("remove");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rehearsal_leaves_everything_as_it_was() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    let how = How {
        rehearse: true,
        ..How::default()
    };
    match move_store(&path, &how, &mut go).expect("rehearsed") {
        Outcome::Rehearsed {
            statements,
            look,
            without,
            wiped_for_good,
        } => {
            assert_eq!(without, []);
            assert!(wiped_for_good);
            assert_eq!(statements, ROWS - 1);
            assert_eq!(look.stops, []);
        }
        other => panic!("{other:?}"),
    }
    let left: Vec<_> = std::fs::read_dir(folder_of(&path))
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(left, ["lock"]);
    assert_eq!(of_old(&path).await, before);
    // a file of the host's in that folder is no store, and stops nothing
    let note = folder_of(&path).join("notes.txt");
    std::fs::write(&note, "mine").expect("write");
    let again = move_store(&path, &how, &mut go);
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
    let e = CegBackend::open(&folder)
        .await
        .err()
        .expect("a copy is refused");
    assert!(e.to_string().contains("not moved to its end"), "{e}");
    before_it_is_used(&path).expect("wiped");
    assert!(!is_in(&folder, WORD));
    assert_eq!(of_old(&path).await, before);

    // the old file is gone and there is only a copy
    let _ = move_store(&path, &How::default(), &mut first);
    let away = home.path().join("away.db");
    std::fs::rename(&path, &away).expect("away");
    assert!(matches!(moves(&path), Err(Refused::Unclear(_))));
    std::fs::rename(&away, &path).expect("back");

    // moved, and then an old file is put back
    std::fs::copy(&path, &away).expect("a copy of the old file");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    let emptied = home.path().join("emptied.db");
    std::fs::rename(&path, &emptied).expect("away");
    std::fs::copy(&away, &path).expect("put back");
    assert!(matches!(moves(&path), Err(Refused::Unclear(_))));
    // the same where a power cut brought back the mark of the copy
    std::fs::write(folder.join("copy"), b"").expect("mark");
    assert!(matches!(moves(&path), Err(Refused::Unclear(_))));
    assert!(matches!(before_it_is_used(&path), Err(Refused::Unclear(_))));
    assert_eq!(of_new(&path).await, before, "nothing of it was wiped");

    // the mark, and no new store
    std::fs::rename(&emptied, &path).expect("back");
    assert_eq!(moves(&path).expect("moved"), moved(&path));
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
    let now = of_old(&path).await;
    assert_ne!(now, before);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
    assert!(
        !is_in(home.path(), signature),
        "what was dropped is in a file"
    );
    assert_eq!(of_new(&path).await, now);
}

#[tokio::test(flavor = "multi_thread")]
async fn damaged_rows_stop_it_and_are_left_out_only_by_name() {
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
    let without = |names: &[&Broken]| How {
        without: names
            .iter()
            .map(|b| (b.table.to_owned(), b.key.clone()))
            .collect(),
        ..How::default()
    };
    // all are told at once, and only those that were not named
    for (how, told) in [
        (How::default(), vec![&first, &unreadable, &its, &bytes]),
        (without(&[&bytes, &its]), vec![&first, &unreadable]),
        (without(&[&unreadable, &first]), vec![&its, &bytes]),
    ] {
        match move_store(&path, &how, &mut go) {
            Err(Refused::Damaged(rows)) => assert_eq!(rows.iter().collect::<Vec<_>>(), told),
            other => panic!("{other:?}"),
        }
        assert!(!folder_of(&path).exists(), "something was written");
        let l = look(&path, &Uses::default()).expect("look");
        assert_eq!(l.stops, [], "nothing was marked");
    }
    // by name it goes on without them, and a whole row that was named too is not left out
    let mut how = without(&[&bytes, &unreadable, &its, &first, &broken(3, Kind::Bytes)]);
    how.rehearse = true;
    match move_store(&path, &how, &mut go).expect("rehearsed") {
        Outcome::Rehearsed {
            statements,
            without,
            ..
        } => {
            assert_eq!(statements, ROWS - 5);
            let told = [
                first.clone(),
                unreadable.clone(),
                its.clone(),
                bytes.clone(),
            ];
            assert_eq!(without, told);
        }
        other => panic!("{other:?}"),
    }
    how.rehearse = false;
    // Stopped when the names are written already. Then one row is whole again, and it is not left out either. And after a second stop one was
    // erased in the old store, and it is nobody's loss any more.
    for change in 0..2 {
        let stopped = move_store(&path, &how, &mut |at| match at {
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
    assert_eq!(
        move_store(&path, &how, &mut go).expect("moved"),
        moved(&path)
    );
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
    assert_eq!(of_new(&path).await, of_old(&whole).await);
    is_emptied(&path);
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
    let done = move_store(&path, &How::default(), &mut |_| {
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
    let moves = || move_store_async(path.clone(), How::default(), |_| ControlFlow::Continue(()));
    let said = moves().await;
    assert!(matches!(said, Err(Refused::InUse)), "{said:?}");
    assert!(!folder_of(&path).exists(), "something was made");
    // it reads and writes as before
    assert_eq!(answers(&node).await, before);
    let one = decode_statement(&statement(ROWS + 1, None)).expect("decode");
    assert!(node.put_edition2_statement(&one).await.expect("put"));
    let before = answers(&node).await;
    drop(node);
    assert_eq!(moves().await.expect("moved"), moved(&path));
    assert_eq!(of_new(&path).await, before);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_built_yet_stops_it() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let c = Connection::open(&path).expect("open");
    c.execute(
        "INSERT INTO local_removal_acks VALUES (zeroblob(32), 1)",
        [],
    )
    .expect("a fact");
    drop(c);
    match moves(&path) {
        Err(Refused::Stops(l)) => assert_eq!(l.stops, [Stop::NotBuilt("local_removal_acks", 1)]),
        other => panic!("{other:?}"),
    }
    assert!(!folder_of(&path).exists(), "something was made");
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
            let mut bytes = std::fs::read(&file).expect("read");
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
    assert!(
        matches!(done, Err(Refused::Differs("statement", _))),
        "{done:?}"
    );
    assert!(!is_in(&folder, WORD), "the copy is left");
    assert_eq!(of_old(&path).await, before);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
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

/// Left-over rows with a text: the host says that they go or that they stay, and what stays is named at every call.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_left_over_goes_or_is_named_each_time() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    old_free_pages(&path);
    let c = Connection::open(&path).expect("open");
    c.execute_batch(
        "PRAGMA foreign_keys = OFF; \
         INSERT INTO cirislens_revoked_service_tokens VALUES ('SOMEBODYS-WORDS', 'x', 'y', 'z'); \
         INSERT INTO cirislens_maintenance_locks (lock_key, locked_by, locked_at) VALUES ('KEPT-WORDS', 'x', 'y'); \
         INSERT INTO federation_group_tips VALUES ('family', 'b', 'c', 'd', '\"SOMEBODYS-WORDS\"', NULL, 'g');",
    )
    .expect("three rows");
    drop(c);
    let mut how = How::default();
    let stops = |r| match r {
        Err(Refused::Stops(l)) => l.stops.len(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        stops(move_store(&path, &how, &mut go)),
        3,
        "there is no default"
    );
    how.uses.delete = vec![Group::TokenRevocations];
    how.uses.keep = vec![Group::Work];
    assert_eq!(stops(move_store(&path, &how, &mut go)), 1);
    how.uses.earlier = Some(Left::Delete);
    let with = |left: &[(&'static str, u64)]| Outcome::New {
        folder: folder_of(&path),
        old_still_holds: None,
        left: left.to_vec(),
    };
    let kept = with(&[("cirislens_maintenance_locks", 1)]);
    assert_eq!(move_store(&path, &how, &mut go).expect("moved"), kept);
    is_emptied(&path);
    let old = std::fs::read(&path).expect("read");
    assert!(
        old.windows(10).any(|w| w == b"KEPT-WORDS"),
        "what is kept is not there"
    );
    // also when the host says nothing any more
    assert_eq!(moves(&path).expect("moved"), kept);
    // and it can let it go later
    how.uses.keep = vec![];
    how.uses.delete = vec![Group::Work];
    assert_eq!(move_store(&path, &how, &mut go).expect("moved"), with(&[]));
    let old = std::fs::read(&path).expect("read");
    assert!(!old.windows(10).any(|w| w == b"KEPT-WORDS"));
}

/// The power goes at operations all along on the new store's files, with what was not safe there, missing or torn. The old file is on the machine's own disk:
/// it is as it was before the mark or behind it. After each cut exactly one store is in use, and the next call ends the move.
#[tokio::test(flavor = "multi_thread")]
async fn a_power_cut_under_the_new_store() {
    // every operation on a store of a few statements, then two batches: every third operation, or every one with `CIRIS_MOVE_CUTS=all`
    cuts_under(12, 1).await;
    let all = std::env::var("CIRIS_MOVE_CUTS").is_ok();
    cuts_under(300, if all { 1 } else { 3 }).await;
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
    let cuts: Vec<(usize, u64)> = (0..=record.len())
        .filter(|n| n % every == 0 || n.abs_diff(at) <= 3)
        .flat_map(|n| {
            let near = n.abs_diff(at) <= 3;
            (0..5)
                .filter(move |v| near || *v == n as u64 / 3 % 5)
                .map(move |v| (n, v))
        })
        .collect();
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
            for (n, variant) in part {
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
                    if !is_marked && n % 3 == 0 {
                        before_it_is_used(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                        assert_eq!(of_old(&path).await, before, "{what}");
                    }
                    let done = moves(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                    assert_eq!(done, moved(&path), "{what}");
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

/// Too little room at the start, and a disk that becomes full at any point. The old store stays in use, and nothing of the copy is left.
#[tokio::test(flavor = "multi_thread")]
async fn a_disk_with_too_little_room() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = old_store(home.path()).await;
    let before = of_old(&path).await;
    let name = folder_of(&path).display().to_string();
    let need = look(&path, &Uses::default()).expect("look").need;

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
        put_disk(&name, &disk);
        let on = disk.clone();
        let mut first = true;
        at_each_point(move |_| {
            if std::mem::take(&mut first) {
                on.set_free(Some(free));
            }
        });
        let done = moves(&path);
        at_each_point(|_| ());
        assert!(matches!(done, Err(Refused::Full)), "{free}: {done:?}");
        full += 1;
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
    let l = look(&path, &Uses::default()).expect("look");
    assert_eq!(l.stops, [Stop::Moved]);
    assert!(
        before_it_is_used(&path).is_err(),
        "the old store is given out"
    );
    // with room again the next call does the rest
    disk.set_free(None);
    assert_eq!(moves(&path).expect("moved"), moved(&path));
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
        done => assert_eq!(done, moved(path)),
    }
}

/// The process is killed from outside, at any time. The tries are spread over the time that a whole move takes.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_from_outside() {
    const TRIES: u32 = 40;
    let home = tempfile::tempdir().expect("tempdir");
    let first = old_store(home.path()).await;
    let before = of_old(&first).await;
    let begin = |home: &Path| {
        let path = home.join("old.db");
        std::fs::copy(&first, &path).expect("copy");
        let child = Command::new(std::env::current_exe().expect("this program"))
            .args(["--ignored", "--exact", "child"])
            .env("CIRIS_MOVE_CHILD", &path)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("a child");
        (path, child)
    };
    let whole = {
        let home = tempfile::tempdir().expect("tempdir");
        let begun = std::time::Instant::now();
        assert!(begin(home.path()).1.wait().expect("ended").success());
        begun.elapsed()
    };
    let (mut in_old, mut in_new, mut ended) = (0, 0, 0);
    for n in 0..TRIES {
        let home = tempfile::tempdir().expect("tempdir");
        let (path, mut child) = begin(home.path());
        std::thread::sleep(whole * n / TRIES);
        child.kill().expect("kill");
        if child.wait().expect("ended").success() {
            ended += 1;
        } else if look(&path, &Uses::default())
            .expect("look")
            .stops
            .is_empty()
        {
            in_old += 1;
            if n % 2 == 0 {
                before_it_is_used(&path).expect("the old store is in use");
                assert_eq!(of_old(&path).await, before, "try {n}");
            }
        } else {
            in_new += 1;
        }
        assert_eq!(moves(&path).expect("moved"), moved(&path), "try {n}");
        assert_eq!(of_new(&path).await, before, "try {n}");
        is_emptied(&path);
    }
    println!("{in_old} killed before the mark, {in_new} behind it, {ended} had ended");
    assert!(in_old > 0 && in_new > 0, "{in_old}, {in_new}");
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
                let l = look(&path, &Uses::default()).unwrap_or_else(|e| panic!("{what}: {e}"));
                if l.stops.contains(&Stop::Moved) {
                    marked += 1;
                } else if n / every % 4 != 3 {
                    before_it_is_used(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                    assert_eq!(of_old(&path).await, before, "{what}");
                }
                let done = moves(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(done, moved(&path), "{what}");
                assert_eq!(of_new(&path).await, before, "{what}");
                is_emptied(&path);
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

/// The process ends itself at each step in turn. Then exactly one store is in use, it has every answer, and the next call ends the move.
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_at_every_step() {
    let home = tempfile::tempdir().expect("tempdir");
    let first = old_store(home.path()).await;
    old_free_pages(&first);
    let before = of_old(&first).await;
    let workers = 4;
    let all = (0..workers).map(|w| {
        let (first, before) = (first.clone(), before.clone());
        tokio::spawn(async move {
            let (mut n, mut in_old, mut in_new, mut zeros) = (w + 1, 0, 0, 0);
            loop {
                let home = tempfile::tempdir().expect("tempdir");
                let path = home.path().join("old.db");
                std::fs::copy(&first, &path).expect("copy");
                let ended = Command::new(std::env::current_exe().expect("this program"))
                    .args(["--ignored", "--exact", "child"])
                    .env("CIRIS_MOVE_CHILD", &path)
                    .env("CIRIS_MOVE_DIES_AT", n.to_string())
                    .output()
                    .expect("a child");
                if ended.status.success() {
                    assert!(n > 20, "it had only {n} steps");
                    return (n, in_old, in_new, zeros);
                }
                let said = String::from_utf8_lossy(&ended.stdout).into_owned();
                assert!(!said.contains("FAILED"), "step {n}: {said}");
                let l = look(&path, &Uses::default()).expect("look");
                if l.stops.contains(&Stop::Moved) {
                    in_new += 1;
                    zeros += usize::from(no_page_is_free(&path));
                } else if n % 2 == 0 {
                    // the old store is used first
                    in_old += 1;
                    before_it_is_used(&path).expect("used");
                    assert!(
                        !is_in(&folder_of(&path), WORD),
                        "step {n}: the copy has texts"
                    );
                    assert_eq!(of_old(&path).await, before, "step {n}");
                } else {
                    in_old += 1;
                }
                assert_eq!(moves(&path).expect("it goes on"), moved(&path), "step {n}");
                assert_eq!(of_new(&path).await, before, "step {n}");
                is_emptied(&path);
                n += workers;
            }
        })
    });
    let mut most = 0;
    let (mut old, mut new, mut zeros) = (0, 0, 0);
    for w in all.collect::<Vec<_>>() {
        let (n, in_old, in_new, in_zeros) = w.await.expect("a worker");
        zeros += in_zeros;
        most = most.max(n);
        old += in_old;
        new += in_new;
    }
    println!(
        "{old} kills before the change and {new} after it, {zeros} with every free page filled"
    );
    assert!(zeros > 0, "the free pages were never filled");
    assert!(old >= 5 && new >= 20, "{old} {new}, {most}");
}
