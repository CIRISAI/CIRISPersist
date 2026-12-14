//! v62.12.0 -- the phone fixes, task 1 and 2.
//!
//! maintain(): PRAGMA optimize every call; a full VACUUM only past 25%
//! freelist or when forced. Postgres keeps its always-VACUUM ANALYZE and the
//! report says so. Android defaults: 64 MiB mmap, 4 readers.
#![cfg(feature = "sqlite")]

#[cfg(all(feature = "postgres", feature = "test-anchor"))]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

use ciris_persist::maintenance::sqlite::{
    statistics_plan, SqliteMaintenanceBackend, StatisticsPlan,
};
use ciris_persist::maintenance::MaintenanceService;
use ciris_persist::store::sqlite_conn_model::{
    mmap_bytes_for, readers_for, resolve_tuning, ANDROID_MMAP_BYTES, ANDROID_READERS,
};
use ciris_persist::store::{Backend, SqliteBackend};
use parking_lot::Mutex;

fn linked_version(conn: &Mutex<rusqlite::Connection>) -> String {
    conn.lock()
        .query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .unwrap()
}

/// The version branch, as a pure function of the version string: CI links one
/// SQLite, so the old-version arm is only reachable this way.
#[test]
fn the_statistics_plan_follows_the_sqlite_version() {
    use StatisticsPlan::{BoundedAnalyze as Old, OptimizeAllTables as New};
    for (v, want) in [
        ("3.43.2", Old),
        ("3.45.3", Old),
        ("3.46.0", New),
        ("3.46.1", New),
        ("3.50.4", New),
        ("3.9.9", Old),
        ("4.0.0", New),
        ("", Old),
        ("garbage", Old),
        ("3", Old),
    ] {
        assert_eq!(statistics_plan(v), want, "{v:?}");
    }
}

fn freelist(conn: &Mutex<rusqlite::Connection>) -> i64 {
    conn.lock()
        .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_maintain_vacuums_only_past_the_threshold_or_forced() {
    let dir = tempfile::tempdir().unwrap();
    let backend = SqliteBackend::open(dir.path().join("m.db").display().to_string())
        .await
        .unwrap();
    backend.run_migrations().await.unwrap();
    let conn = backend.conn_handle();
    conn.lock()
        .execute_batch("CREATE TABLE junk (id INTEGER PRIMARY KEY, b BLOB);")
        .unwrap();
    let svc = SqliteMaintenanceBackend::new(conn.clone());
    // Settle the migrated file: a forced VACUUM leaves no freelist.
    svc.maintain_with(true).await.unwrap();

    let fresh = svc.maintain_with(false).await.unwrap();
    assert_eq!(
        fresh.vacuum.statistics,
        match statistics_plan(&linked_version(&conn)) {
            StatisticsPlan::OptimizeAllTables => "optimize_all",
            StatisticsPlan::BoundedAnalyze => "analyze_bounded",
        },
        "the statistics arm that ran is the one this SQLite's version names"
    );
    assert_eq!(
        fresh.vacuum.optimized,
        fresh.vacuum.statistics == "optimize_all"
    );
    conn.lock()
        .execute_batch("PRAGMA analysis_limit=777;")
        .unwrap();
    svc.maintain_with(false).await.unwrap();
    let held: i64 = conn
        .lock()
        .query_row("PRAGMA analysis_limit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(held, 777, "the caller's analysis_limit is put back");
    conn.lock()
        .execute_batch("PRAGMA analysis_limit=0;")
        .unwrap();
    assert!(!fresh.vacuum.vacuumed, "a fresh db must not VACUUM");

    {
        let g = conn.lock();
        g.execute_batch("BEGIN").unwrap();
        for _ in 0..3000 {
            g.execute("INSERT INTO junk (b) VALUES (zeroblob(4096))", [])
                .unwrap();
        }
        g.execute_batch("COMMIT").unwrap();
        g.execute("DELETE FROM junk", []).unwrap();
    }
    assert!(freelist(&conn) > 100, "setup leaves a large freelist");
    let over = svc.maintain_with(false).await.unwrap();
    assert!(over.vacuum.vacuumed, "past 25% VACUUMs");
    assert!(
        !over.vacuum.statistics.is_empty(),
        "the report says which ran"
    );
    assert_eq!(freelist(&conn), 0, "the VACUUM reclaimed the freelist");

    let forced = svc.maintain_with(true).await.unwrap();
    assert!(forced.vacuum.vacuumed, "forced always VACUUMs");
    let gated = svc.maintain().await.unwrap();
    assert!(
        !gated.vacuum.vacuumed,
        "the trait maintain() is the gated one"
    );
}

/// A table only a READER connection ever used, grown well past its analyzed
/// size, is re-analyzed by a non-VACUUM `maintain()` on the writer. Plain
/// `PRAGMA optimize` would skip it (the writer's planner never used it), and
/// its `sqlite_stat1` would stay stale because the full ANALYZE now runs
/// only with a VACUUM.
#[tokio::test(flavor = "multi_thread")]
async fn maintain_reanalyzes_a_table_only_a_reader_used() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.db").display().to_string();
    let backend = SqliteBackend::open(path.clone()).await.unwrap();
    backend.run_migrations().await.unwrap();
    let svc = SqliteMaintenanceBackend::new(backend.conn_handle());
    svc.maintain_with(true).await.unwrap();

    // Another connection (standing in for the reader pool) owns the table.
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader
        .execute_batch(
            "CREATE TABLE reader_only (a INTEGER, b INTEGER); \
             CREATE INDEX reader_only_a ON reader_only (a); \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10) \
               INSERT INTO reader_only SELECT i, i FROM n; \
             ANALYZE reader_only;",
        )
        .unwrap();
    let stat = |c: &rusqlite::Connection| -> i64 {
        let s: String = c
            .query_row(
                "SELECT stat FROM sqlite_stat1 WHERE tbl = 'reader_only' AND idx = 'reader_only_a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        s.split(' ').next().unwrap().parse().unwrap()
    };
    assert_eq!(stat(&reader), 10, "analyzed at ten rows");
    reader
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 30000) \
               INSERT INTO reader_only SELECT i % 50, i FROM n;",
        )
        .unwrap();
    // The reader queries it, as the pool does.
    let _: i64 = reader
        .query_row("SELECT count(*) FROM reader_only WHERE a = 3", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(stat(&reader), 10, "stale before maintain");

    let r = svc.maintain_with(false).await.unwrap();
    assert!(!r.vacuum.vacuumed, "the non-VACUUM arm");
    assert!(
        stat(&reader) > 1000,
        "the non-VACUUM maintain re-analyzed a table only the reader used: {}",
        stat(&reader)
    );
}

#[test]
fn android_defaults_are_small_and_env_still_wins() {
    assert_eq!(ANDROID_MMAP_BYTES, 64 << 20);
    assert_eq!(ANDROID_READERS, 4);
    assert_eq!(mmap_bytes_for(None, true), 64 << 20);
    assert_eq!(mmap_bytes_for(None, false), 1 << 30);
    assert_eq!(mmap_bytes_for(Some(100 << 20), true), 25 << 20);
    assert_eq!(readers_for(8, true), 4);
    assert_eq!(readers_for(8, false), 8);
    assert_eq!(readers_for(1, false), 2);
    assert_eq!(resolve_tuning(Some("0"), None, None).unwrap().mmap_bytes, 0);
}

#[cfg(all(feature = "postgres", feature = "test-anchor"))]
#[tokio::test(flavor = "multi_thread")]
async fn postgres_maintain_is_unchanged_and_says_so() {
    use ciris_persist::maintenance::postgres::PostgresMaintenanceBackend;
    use ciris_persist::store::Backend;
    use ciris_persist::store::PostgresBackend;
    let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
        eprintln!("postgres skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let backend = PostgresBackend::connect(&dsn).await.unwrap();
    backend.run_migrations().await.unwrap();
    let svc = PostgresMaintenanceBackend::new(std::sync::Arc::new(backend));
    let r = svc.maintain().await.unwrap();
    assert!(r.vacuum.vacuumed, "postgres still runs VACUUM ANALYZE");
    assert!(!r.vacuum.optimized, "postgres has no PRAGMA optimize");
    assert_eq!(r.vacuum.statistics, "vacuum_analyze");
    fresh_pg::drop_pg(&base, &name).await;
}
