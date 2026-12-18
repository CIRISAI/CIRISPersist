//! CIRISPersist#1319 -- the SQLite -wal is bounded.
//!
//! A full VACUUM writes the whole database into the -wal. Under short,
//! overlapping reads the log is never reset, so it kept that size, and each
//! maintain added another database's worth. `maintain` now truncates the log
//! after every VACUUM, the write door truncates a log past the ceiling, and a
//! VACUUM does not start while the log is over the ceiling and cannot be
//! truncated.
#![cfg(feature = "sqlite")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use ciris_persist::maintenance::sqlite::{SqliteMaintenanceBackend, WAL_CEILING_ENV};
use ciris_persist::store::{Backend, SqliteBackend};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags};

/// The ceiling these tests run under (the env is read once per process).
const CEILING: u64 = 4 * 1024 * 1024;
/// Rows of about 900 bytes: a database of about 22 MiB, five times the ceiling.
const ROWS: i64 = 25_000;

fn init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| std::env::set_var(WAL_CEILING_ENV, CEILING.to_string()));
}

fn wal_of(db: &Path) -> u64 {
    let mut p = db.as_os_str().to_owned();
    p.push("-wal");
    std::fs::metadata(PathBuf::from(p))
        .map(|m| m.len())
        .unwrap_or(0)
}

struct Fixture {
    _dir: tempfile::TempDir,
    db: PathBuf,
    backend: SqliteBackend,
    svc: SqliteMaintenanceBackend,
}

async fn fixture() -> Fixture {
    init();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("wal.db");
    let backend = SqliteBackend::open(db.display().to_string()).await.unwrap();
    backend.run_migrations().await.unwrap();
    let conn = backend.conn_handle();
    {
        let g = conn.lock();
        g.execute_batch("CREATE TABLE junk (id INTEGER PRIMARY KEY, k INTEGER, b BLOB);")
            .unwrap();
        g.execute_batch("BEGIN").unwrap();
        for i in 0..ROWS {
            g.execute(
                "INSERT INTO junk (k, b) VALUES (?1, zeroblob(900))",
                [i * 7919 % 100_003],
            )
            .unwrap();
        }
        g.execute_batch("COMMIT").unwrap();
    }
    let svc = SqliteMaintenanceBackend::new(conn);
    // Settle: the migrated file, the first VACUUM and an empty log.
    svc.maintain_with(true).await.unwrap();
    Fixture {
        _dir: dir,
        db,
        backend,
        svc,
    }
}

fn reader(db: &Path) -> Connection {
    let c = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.execute_batch("PRAGMA busy_timeout = 5000;").unwrap();
    c
}

/// Threads that read in short, overlapping bursts until `stop` is set.
fn spawn_readers(db: &Path, n: usize, stop: &Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<()>> {
    (0..n)
        .map(|t| {
            let db = db.to_path_buf();
            let stop = stop.clone();
            std::thread::spawn(move || {
                let c = reader(&db);
                let mut i = t as i64;
                while !stop.load(Ordering::Relaxed) {
                    i = (i * 31 + 17) % 15_000;
                    let _: (i64, i64) = c
                        .query_row(
                            "SELECT count(*), COALESCE(sum(length(b)), 0) FROM junk WHERE id > ?1",
                            [i],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .unwrap();
                }
            })
        })
        .collect()
}

async fn churn(f: &Fixture, n: usize) {
    for _ in 0..n {
        f.backend
            .write(|c| {
                c.execute("INSERT INTO junk (k, b) VALUES (1, zeroblob(900))", [])?;
                c.execute("DELETE FROM junk WHERE id = (SELECT min(id) FROM junk)", [])
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Repeated forced VACUUMs under short overlapping reads: the -wal is under
/// the ceiling after every one. Without the truncation after the VACUUM the
/// log keeps the database's size (the incident's shape).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wal_stays_under_the_ceiling_across_repeated_vacuums_under_overlapping_reads() {
    let f = fixture().await;
    let stop = Arc::new(AtomicBool::new(false));
    let readers = spawn_readers(&f.db, 6, &stop);
    let mut worst = 0u64;
    for round in 0..5 {
        churn(&f, 40).await;
        let rep = f.svc.maintain_with(true).await.unwrap();
        let wal = wal_of(&f.db);
        worst = worst.max(wal);
        assert!(rep.vacuum.vacuumed, "round {round}: the VACUUM ran");
        assert!(
            wal <= CEILING,
            "round {round}: the -wal is {wal} bytes after a VACUUM, ceiling {CEILING}; report {:?}",
            rep.vacuum
        );
        assert!(rep.vacuum.wal_bytes_after <= CEILING);
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().unwrap();
    }
    eprintln!("worst -wal after a VACUUM: {worst} bytes");
}

/// A reader that holds a snapshot blocks the truncation. The report says so,
/// the next VACUUM is skipped (not run on top of a log it cannot reset), and
/// once the reader ends the log is truncated by the write door (after its
/// retry interval) or by the next maintain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_reader_blocks_the_truncation_it_is_reported_and_the_next_vacuum_is_skipped() {
    let f = fixture().await;
    let held = reader(&f.db);
    let snap = held.unchecked_transaction().unwrap();
    let _: i64 = snap
        .query_row("SELECT count(*) FROM junk", [], |r| r.get(0))
        .unwrap();
    churn(&f, 5).await;

    let first = f.svc.maintain_with(true).await.unwrap();
    assert!(first.vacuum.vacuumed, "a snapshot does not stop a VACUUM");
    assert_eq!(first.vacuum.wal_truncation, "blocked", "{:?}", first.vacuum);
    assert!(
        first.vacuum.wal_bytes_after > CEILING,
        "the log is over the ceiling while the reader holds"
    );

    let second = f.svc.maintain_with(true).await.unwrap();
    assert!(
        !second.vacuum.vacuumed,
        "no VACUUM on a log it cannot reset"
    );
    assert_eq!(
        second.vacuum.skipped_reason.as_deref(),
        Some("wal_over_ceiling"),
        "{:?}",
        second.vacuum
    );
    assert_eq!(second.vacuum.wal_truncation, "blocked");
    assert!(
        second.archive.per_module.contains_key("telemetry"),
        "the rest of maintain ran"
    );
    let held_size = wal_of(&f.db);
    assert!(held_size > CEILING);

    drop(snap);
    drop(held);
    // The write door retries a blocked truncation at most every few seconds.
    tokio::time::sleep(Duration::from_secs(6)).await;
    f.backend
        .write(|c| c.execute("INSERT INTO junk (k, b) VALUES (2, zeroblob(900))", []))
        .await
        .unwrap();
    assert!(
        wal_of(&f.db) <= CEILING,
        "the next write after the reader ended truncated the log"
    );

    // And the maintain path does it too, with no write at all.
    let held = reader(&f.db);
    let snap = held.unchecked_transaction().unwrap();
    let _: i64 = snap
        .query_row("SELECT count(*) FROM junk", [], |r| r.get(0))
        .unwrap();
    churn(&f, 3).await;
    f.svc.maintain_with(true).await.unwrap();
    drop(snap);
    drop(held);
    let third = f.svc.maintain_with(false).await.unwrap();
    assert!(
        wal_of(&f.db) <= CEILING,
        "maintain truncated an over-ceiling log: {:?}",
        third.vacuum
    );
}

/// Two maintain calls at once in one process, and one from a second
/// connection: no error, and no growth once they are done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_maintain_calls_do_not_error_or_grow_the_log() {
    let f = fixture().await;
    let svc = Arc::new(SqliteMaintenanceBackend::new(f.backend.conn_handle()));
    let other = {
        let c = Connection::open(&f.db).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 30000; \
             PRAGMA journal_size_limit = 67108864;",
        )
        .unwrap();
        Arc::new(SqliteMaintenanceBackend::new(Arc::new(Mutex::new(c))))
    };
    for _ in 0..3 {
        let a = svc.clone();
        let b = svc.clone();
        let c = other.clone();
        let (ra, rb, rc) = tokio::join!(
            tokio::spawn(async move { a.maintain_with(true).await }),
            tokio::spawn(async move { b.maintain_with(true).await }),
            tokio::spawn(async move { c.maintain_with(true).await }),
        );
        for r in [ra, rb, rc] {
            let rep = r.unwrap().expect("an overlapping maintain is not an error");
            if !rep.vacuum.vacuumed {
                assert!(
                    rep.vacuum.skipped_reason.is_some(),
                    "a VACUUM that did not run says why: {:?}",
                    rep.vacuum
                );
            }
        }
    }
    // A quiet maintain settles whatever a busy truncation left.
    svc.maintain_with(false).await.unwrap();
    assert!(
        wal_of(&f.db) <= CEILING,
        "the log is bounded after the overlap"
    );
}

/// A maintain with nothing to do reads the log's size and does no more:
/// no VACUUM, no truncation, no skip.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_maintain_does_no_wal_work() {
    let f = fixture().await;
    let started = std::time::Instant::now();
    for _ in 0..20 {
        let rep = f.svc.maintain_with(false).await.unwrap();
        assert!(!rep.vacuum.vacuumed);
        assert!(rep.vacuum.skipped_reason.is_none());
        assert_eq!(rep.vacuum.wal_truncation, "", "no checkpoint was asked for");
        // PRAGMA optimize writes the statistics tables, so the log may grow
        // by a page or two; it is never a truncation and never a VACUUM's worth.
        assert!(
            rep.vacuum
                .wal_bytes_after
                .abs_diff(rep.vacuum.wal_bytes_before)
                < 256 * 1024,
            "{:?}",
            rep.vacuum
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "twenty idle maintain calls took {:?}",
        started.elapsed()
    );
}

/// An in-memory database has no file to bound: the report says so, no error.
#[tokio::test]
async fn an_in_memory_database_reports_no_wal() {
    init();
    let backend = SqliteBackend::open_in_memory().await.unwrap();
    backend.run_migrations().await.unwrap();
    let svc = SqliteMaintenanceBackend::new(backend.conn_handle());
    let rep = svc.maintain_with(true).await.unwrap();
    assert!(rep.vacuum.vacuumed);
    assert_eq!(rep.vacuum.wal_truncation, "");
    assert_eq!(
        (rep.vacuum.wal_bytes_before, rep.vacuum.wal_bytes_after),
        (0, 0)
    );
}

// ---- free space before a VACUUM (CIRISPersist#1319) -----------------------

use ciris_persist::federation::{FreeBytesSource, StubFreeBytes};
use ciris_persist::maintenance::MaintenanceService;

/// A source that cannot read the volume.
struct Unreadable;
impl FreeBytesSource for Unreadable {
    fn free_bytes(&self, _p: &Path) -> std::io::Result<u64> {
        Err(std::io::Error::other("no reading"))
    }
}

fn leave_a_freelist(f: &Fixture) {
    let g = f.backend.conn_handle();
    let g = g.lock();
    g.execute("DELETE FROM junk WHERE id <= 12000", []).unwrap();
}

/// Too little room for the temporary copy and the log: no VACUUM, the reason
/// and the numbers are in the report, and `PRAGMA optimize` and archiving
/// still ran. `force_vacuum` does not override it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_little_free_space_skips_the_vacuum_and_the_rest_runs() {
    let f = fixture().await;
    leave_a_freelist(&f);
    let free_pages_before: i64 = f
        .backend
        .conn_handle()
        .lock()
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .unwrap();
    assert!(free_pages_before > 100);
    let low = Arc::new(StubFreeBytes::new(1024 * 1024));
    let svc =
        SqliteMaintenanceBackend::new(f.backend.conn_handle()).with_free_bytes_source(low.clone());
    for force in [false, true] {
        let rep = svc.maintain_with(force).await.unwrap();
        assert!(!rep.vacuum.vacuumed, "force={force}: no room, no VACUUM");
        assert_eq!(
            rep.vacuum.skipped_reason.as_deref(),
            Some("free_space_low"),
            "force={force}: {:?}",
            rep.vacuum
        );
        assert!(rep.vacuum.space_needed_bytes > 1024 * 1024);
        assert_eq!(rep.vacuum.space_free_bytes, Some(1024 * 1024));
        assert!(!rep.vacuum.statistics.is_empty(), "statistics still ran");
        assert!(
            rep.archive.per_module.contains_key("telemetry"),
            "archiving still ran"
        );
        assert_eq!(
            rep.vacuum.wal_truncation, "truncated",
            "no room for a VACUUM, but the log is still truncated"
        );
    }
    let after: i64 = f
        .backend
        .conn_handle()
        .lock()
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .unwrap();
    assert_eq!(after, free_pages_before, "the file was not rebuilt");

    // Room again: the same call VACUUMs.
    low.set(u64::MAX / 2);
    let rep = svc.maintain_with(false).await.unwrap();
    assert!(rep.vacuum.vacuumed, "{:?}", rep.vacuum);
    assert!(rep.vacuum.skipped_reason.is_none());
    assert!(rep.vacuum.space_needed_bytes > 0);

    // The explicit door applies the same check.
    leave_a_freelist(&f);
    low.set(1024);
    let r = svc.vacuum_substrate().await.unwrap();
    assert!(!r.vacuumed);
    assert_eq!(r.skipped_reason.as_deref(), Some("free_space_low"));
}

/// Readings taken one after the other that fall by 3 MiB each call, as
/// when something else writes to the volume between them. `volumes_differ`:
/// the source is CERTAIN the database and the temporary directory are two
/// volumes; otherwise it keeps the trait default (one volume).
struct Draining {
    next: std::sync::atomic::AtomicU64,
    volumes_differ: bool,
}
impl FreeBytesSource for Draining {
    fn free_bytes(&self, _p: &Path) -> std::io::Result<u64> {
        let step = 3 * 1024 * 1024;
        let v = self.next.load(std::sync::atomic::Ordering::Relaxed);
        self.next
            .store(v.saturating_sub(step), std::sync::atomic::Ordering::Relaxed);
        Ok(v)
    }
    fn same_volume(&self, _a: &Path, _b: &Path) -> bool {
        !self.volumes_differ
    }
}

/// One volume whose second reading is a few MB smaller than the first: the
/// two needs are SUMMED (each would fit alone, both do not), so no VACUUM.
/// Where the source is certain of two volumes, each is checked alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_reading_a_few_mb_smaller_is_still_one_volume() {
    let f = fixture().await;
    let mib = 1024 * 1024;
    let one = Arc::new(Draining {
        next: (70 * mib).into(),
        volumes_differ: false,
    });
    let svc = SqliteMaintenanceBackend::new(f.backend.conn_handle()).with_free_bytes_source(one);
    let rep = svc.maintain_with(true).await.unwrap();
    assert!(!rep.vacuum.vacuumed, "{:?}", rep.vacuum);
    assert_eq!(
        rep.vacuum.skipped_reason.as_deref(),
        Some("free_space_low"),
        "{:?}",
        rep.vacuum
    );
    let two = Arc::new(Draining {
        next: (70 * mib).into(),
        volumes_differ: true,
    });
    let svc = SqliteMaintenanceBackend::new(f.backend.conn_handle()).with_free_bytes_source(two);
    let rep = svc.maintain_with(true).await.unwrap();
    assert!(rep.vacuum.vacuumed, "{:?}", rep.vacuum);
}

/// The database's directory has all the room there is; every other path is
/// nearly full. The source does not know whether they are two volumes (the
/// trait default).
struct FullElsewhere {
    db_dir: PathBuf,
}
impl FreeBytesSource for FullElsewhere {
    fn free_bytes(&self, p: &Path) -> std::io::Result<u64> {
        Ok(if p == self.db_dir.as_path() {
            u64::MAX / 2
        } else {
            1024 * 1024
        })
    }
}

/// Room on the database's volume, a full temporary volume, a source that
/// does not know they are two: the temporary copy alone is checked on the
/// temporary directory, so the VACUUM is skipped, not started and failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_temp_volume_skips_the_vacuum_even_when_the_source_does_not_know() {
    let f = fixture().await;
    // A VACUUM is due without `force` only over a freelist.
    leave_a_freelist(&f);
    let src = Arc::new(FullElsewhere {
        db_dir: f.db.parent().unwrap().to_path_buf(),
    });
    let svc = SqliteMaintenanceBackend::new(f.backend.conn_handle()).with_free_bytes_source(src);
    for force in [false, true] {
        let rep = svc.maintain_with(force).await.unwrap();
        assert!(!rep.vacuum.vacuumed, "force={force}: {:?}", rep.vacuum);
        assert_eq!(
            rep.vacuum.skipped_reason.as_deref(),
            Some("free_space_low"),
            "{:?}",
            rep.vacuum
        );
        assert_eq!(rep.vacuum.space_free_bytes, Some(1024 * 1024));
    }
}

/// A free-space read that fails is treated as not enough: the VACUUM is
/// optional and its failure mode is a full disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_free_space_skips_the_vacuum() {
    let f = fixture().await;
    let svc = SqliteMaintenanceBackend::new(f.backend.conn_handle())
        .with_free_bytes_source(Arc::new(Unreadable));
    let rep = svc.maintain_with(true).await.unwrap();
    assert!(!rep.vacuum.vacuumed);
    assert_eq!(
        rep.vacuum.skipped_reason.as_deref(),
        Some("free_space_unknown")
    );
    assert_eq!(rep.vacuum.space_free_bytes, None);
}

// ---- the full footprint (CIRISPersist#1319) -------------------------------

use ciris_persist::maintenance::{MaintenanceReport, RetentionPolicy};

fn size_of(p: &Path, suffix: &str) -> u64 {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    std::fs::metadata(PathBuf::from(s))
        .map(|m| m.len())
        .unwrap_or(0)
}

/// The report lists the database, the -wal and the -shm separately and their
/// sum; the files agree with the disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_maintenance_report_carries_the_footprint_by_file() {
    let f = fixture().await;
    let rep = f.svc.maintain_with(false).await.unwrap();
    let fp = rep.footprint;
    assert_eq!(fp.database_bytes, size_of(&f.db, ""));
    assert_eq!(fp.wal_bytes, size_of(&f.db, "-wal"));
    assert_eq!(fp.shm_bytes, size_of(&f.db, "-shm"));
    assert!(fp.database_bytes > 10 * 1024 * 1024, "{fp:?}");
    assert!(fp.shm_bytes > 0, "the wal-index is a file: {fp:?}");
    assert_eq!(
        fp.total_bytes,
        fp.database_bytes + fp.wal_bytes + fp.shm_bytes + fp.temp_bytes
    );
    assert_eq!(f.svc.footprint(false).temp_bytes, 0, "the cheap reading");
}

/// An in-memory database has no files: zeros, no error.
#[tokio::test]
async fn an_in_memory_database_reports_a_zero_footprint() {
    init();
    let backend = SqliteBackend::open_in_memory().await.unwrap();
    backend.run_migrations().await.unwrap();
    let svc = SqliteMaintenanceBackend::new(backend.conn_handle());
    let rep = svc.maintain_with(false).await.unwrap();
    assert_eq!(rep.footprint, Default::default());
    assert_eq!(rep.footprint.total_bytes, 0);
}

/// A payload from before the footprint decodes: every new field defaults.
#[test]
fn an_older_maintenance_payload_still_decodes() {
    let old = r#"{"vacuum":{"dialect":"sqlite","elapsed_ms":3},
        "archive":{"per_module":{},"total_removed":0},
        "started_at":"2026-01-01T00:00:00Z","elapsed_ms":3}"#;
    let rep: MaintenanceReport = serde_json::from_str(old).unwrap();
    assert_eq!(rep.footprint.total_bytes, 0);
    assert!(rep.vacuum.vacuumed, "an old payload always vacuumed");
    assert!(rep.vacuum.skipped_reason.is_none());
    assert_eq!(rep.vacuum.wal_truncation, "");
    assert_eq!(rep.vacuum.wal_bytes_before, 0);
    assert_eq!(rep.vacuum.space_needed_bytes, 0);
}

/// **A big -wal never makes a sweep delete rows.** The pressure trigger reads
/// the database's own size; a reader's snapshot lets the log grow to the size
/// of the database, the footprint passes the trigger, and the sweep does not
/// fire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_big_wal_does_not_make_the_retention_sweep_delete_rows() {
    let f = fixture().await;
    let conn = f.backend.conn_handle();
    conn.lock()
        .execute_batch(
            "CREATE TABLE ret_wal (ts TEXT NOT NULL); \
             INSERT INTO ret_wal VALUES ('2000-01-01T00:00:00Z');",
        )
        .unwrap();
    let held = reader(&f.db);
    let snap = held.unchecked_transaction().unwrap();
    let _: i64 = snap
        .query_row("SELECT count(*) FROM junk", [], |r| r.get(0))
        .unwrap();
    // Rewrites every row's page: the log grows by about the database's size.
    conn.lock()
        .execute("UPDATE junk SET k = k + 1", [])
        .unwrap();
    let (pc, ps): (i64, i64) = {
        let g = conn.lock();
        (
            g.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap(),
            g.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap(),
        )
    };
    let db_size = (pc * ps) as u64;
    let trigger = db_size + 1024 * 1024;
    f.svc
        .set_retention(
            "ret_wal".into(),
            RetentionPolicy {
                min_keep_secs: 0,
                time_column: "ts".into(),
                pressure_trigger_bytes: Some(trigger),
                pressure_target_bytes: Some(trigger / 2),
                interval_secs: 60,
            },
        )
        .await
        .unwrap();
    let reports = f.svc.run_retention(chrono::Utc::now()).await.unwrap();
    let r = reports.iter().find(|r| r.table_name == "ret_wal").unwrap();
    assert!(
        r.footprint.total_bytes > trigger,
        "the files on disk pass the trigger ({:?} vs {trigger})",
        r.footprint
    );
    assert!(r.footprint.wal_bytes > 1024 * 1024);
    assert_eq!(r.db_size_bytes, db_size);
    assert!(!r.swept, "the database is under the trigger: no sweep");
    let left: i64 = conn
        .lock()
        .query_row("SELECT count(*) FROM ret_wal", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 1, "no row was deleted because the log was big");
    drop(snap);
    drop(held);
}

// ---- the cheap space read (CIRISPersist#1319) -----------------------------

/// Write a lot, delete it: `free_inside_bytes` goes up while the file stays
/// the same size; after a VACUUM it is near zero. A call while a write
/// transaction is open comes back promptly.
#[allow(clippy::await_holding_lock)] // the held writer is the point
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_space_reports_the_pages_deletes_freed_and_does_not_wait_for_the_writer() {
    let f = fixture().await;
    let before =
        ciris_persist::maintenance::sqlite::SqliteMaintenanceBackend::new(f.backend.conn_handle())
            .footprint(false);
    assert!(before.free_inside_bytes < 1024 * 1024, "{before:?}");

    f.backend
        .write(|c| c.execute("DELETE FROM junk WHERE id <= 12000", []))
        .await
        .unwrap();
    let engine_view = f
        .backend
        .read(|c| c.query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0)))
        .await
        .unwrap();
    assert!(engine_view > 100);
    let after = f.svc.footprint(false);
    assert!(
        after.free_inside_bytes > 5 * 1024 * 1024,
        "deletes freed pages inside the file: {after:?}"
    );
    assert_eq!(
        after.database_bytes, before.database_bytes,
        "the file did not shrink"
    );

    // A write transaction is open on the writer: the reader-pool read is prompt.
    let conn = f.backend.conn_handle();
    let g = conn.lock();
    g.execute_batch("BEGIN IMMEDIATE").unwrap();
    let t = std::time::Instant::now();
    let read = f
        .backend
        .read_within(Duration::from_millis(250), |c| {
            c.query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0))
        })
        .await
        .expect("a reader is free")
        .unwrap();
    assert!(read > 100);
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "took {:?}",
        t.elapsed()
    );
    g.execute_batch("ROLLBACK").unwrap();
    drop(g);

    f.svc.maintain_with(true).await.unwrap();
    let vacuumed = f.svc.footprint(false);
    assert!(vacuumed.free_inside_bytes < 1024 * 1024, "{vacuumed:?}");
    assert!(vacuumed.database_bytes < after.database_bytes);
}
