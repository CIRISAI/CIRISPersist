//! CIRISPersist#1319 -- how many free bytes does a delete need?
//!
//! With `secure_delete = ON` (the writer's pragma block) a delete zeroes every
//! freed page, so it writes its pages into the -wal first. A delete never
//! grows the database file; what it needs is room for those frames.
//!
//! Part A counts, on any disk: the -wal growth and the database growth of
//! (1) withdrawing one message and (2) deleting one large file's chunks in
//! one transaction. The numbers are printed, not asserted.
//!
//! Part B, where the runner allows a small tmpfs (`sudo -n mount`), leaves
//! about 1 MiB free and runs the large delete: it fails with a disk-full
//! error, everything is rolled back, and the same delete works once there is
//! room again. Only the rollback and the retry are asserted; without a tmpfs
//! the part is skipped and says so.
#![cfg(feature = "sqlite")]

use std::path::{Path, PathBuf};

use ciris_persist::store::{Backend, SqliteBackend};

const CHUNKS: i64 = 3_000; // 16 KiB each: one 48 MiB file
const CHUNK_BYTES: i64 = 16 * 1024;
const MESSAGES: i64 = 20_000;

fn size_of(db: &Path, suffix: &str) -> u64 {
    let mut s = db.as_os_str().to_owned();
    s.push(suffix);
    std::fs::metadata(PathBuf::from(s))
        .map(|m| m.len())
        .unwrap_or(0)
}

async fn build(db: &Path) -> SqliteBackend {
    let b = SqliteBackend::open(db.display().to_string()).await.unwrap();
    b.run_migrations().await.unwrap();
    b.write(|c| {
        c.execute_batch(
            "CREATE TABLE messages (id INTEGER PRIMARY KEY, thread TEXT, body BLOB);
             CREATE INDEX messages_thread ON messages (thread);
             CREATE TABLE chunks (file_id INTEGER, n INTEGER, b BLOB, PRIMARY KEY (file_id, n));
             BEGIN;",
        )?;
        for i in 0..MESSAGES {
            c.execute(
                "INSERT INTO messages (thread, body) VALUES (?1, zeroblob(1024))",
                [format!("thread-{}", i % 50)],
            )?;
        }
        for n in 0..CHUNKS {
            c.execute(
                "INSERT INTO chunks (file_id, n, b) VALUES (1, ?1, zeroblob(?2))",
                [n, CHUNK_BYTES],
            )?;
        }
        // A second, small file so a delete by file never empties the table.
        for n in 0..10 {
            c.execute(
                "INSERT INTO chunks (file_id, n, b) VALUES (2, ?1, zeroblob(?2))",
                [n, CHUNK_BYTES],
            )?;
        }
        c.execute_batch("COMMIT;")
    })
    .await
    .unwrap();
    settle(&b, db).await;
    b
}

/// An empty log, so the next write's -wal size is that write alone.
async fn settle(b: &SqliteBackend, db: &Path) {
    b.write(|c| {
        c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, i64>(0)
        })
    })
    .await
    .unwrap();
    assert_eq!(size_of(db, "-wal"), 0, "settled");
}

const WITHDRAW_ONE: &str = "DELETE FROM messages WHERE id = 777";
const DELETE_FILE: &str = "DELETE FROM chunks WHERE file_id = 1";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn part_a_what_a_delete_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("del.db");
    let b = build(&db).await;
    let secure: i64 = b
        .write(|c| c.query_row("PRAGMA secure_delete", [], |r| r.get(0)))
        .await
        .unwrap();
    assert_eq!(secure, 1, "the writer runs with secure_delete ON");
    let db_bytes = size_of(&db, "");
    eprintln!("DELETE-SPACE database {db_bytes} bytes, secure_delete={secure}");
    for (label, sql) in [
        ("withdraw one message", WITHDRAW_ONE),
        ("delete one 48 MiB file", DELETE_FILE),
    ] {
        let db_before = size_of(&db, "");
        b.write(move |c| c.execute(sql, [])).await.unwrap();
        let wal = size_of(&db, "-wal");
        let db_after = size_of(&db, "");
        eprintln!(
            "DELETE-SPACE {label}: -wal grew {wal} bytes, database file grew {} bytes",
            db_after.saturating_sub(db_before)
        );
        settle(&b, &db).await;
    }
}

/// Mount a small tmpfs on `dir`; `false` when the runner does not allow it.
fn mount_tmpfs(dir: &Path, mib: u32) -> bool {
    std::process::Command::new("sudo")
        .args(["-n", "mount", "-t", "tmpfs", "-o"])
        .arg(format!("size={mib}m,mode=1777"))
        .arg("tmpfs")
        .arg(dir)
        .status()
        .is_ok_and(|s| s.success())
}

fn umount(dir: &Path) {
    let _ = std::process::Command::new("sudo")
        .args(["-n", "umount"])
        .arg(dir)
        .status();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn part_b_a_full_disk_rolls_the_delete_back_and_the_retry_works() {
    let outer = tempfile::tempdir().unwrap();
    let dir = outer.path().join("small");
    std::fs::create_dir(&dir).unwrap();
    if !mount_tmpfs(&dir, 300) {
        eprintln!("DELETE-SPACE part B skipped: this runner does not allow a tmpfs mount");
        return;
    }
    let db = dir.join("full.db");
    let b = build(&db).await;
    // Fill the volume, then give back about 1 MiB.
    let filler = dir.join("filler");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&filler).unwrap();
        let block = vec![0u8; 256 * 1024];
        while f.write_all(&block).is_ok() {}
        let _ = f.flush();
        let len = std::fs::metadata(&filler).unwrap().len();
        f.set_len(len.saturating_sub(1024 * 1024)).unwrap();
    }
    let count = |b: &SqliteBackend| {
        let b = b.conn_handle();
        let g = b.lock();
        g.query_row("SELECT count(*) FROM chunks WHERE file_id = 1", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(count(&b), CHUNKS);

    let failed = b.write(|c| c.execute(DELETE_FILE, [])).await;
    match &failed {
        Err(e) => eprintln!(
            "DELETE-SPACE ~1 MiB free, large delete: error {:?} ({e})",
            e.sqlite_error_code()
        ),
        Ok(n) => eprintln!("DELETE-SPACE ~1 MiB free, large delete: succeeded ({n} rows)"),
    }
    if failed.is_err() {
        assert_eq!(count(&b), CHUNKS, "everything was rolled back");
    }
    let one = b.write(|c| c.execute(WITHDRAW_ONE, [])).await;
    eprintln!(
        "DELETE-SPACE ~1 MiB free, withdraw one message: {:?}",
        one.as_ref().map_err(|e| e.sqlite_error_code())
    );

    if failed.is_err() {
        std::fs::remove_file(&filler).unwrap();
        b.write(|c| c.execute(DELETE_FILE, [])).await.unwrap();
        assert_eq!(count(&b), 0, "the same delete works once there is room");
    }
    drop(b);
    umount(&dir);
}
