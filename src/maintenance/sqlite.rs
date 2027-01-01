//! SQLite impl of [`MaintenanceService`] (v1.2.0, CIRISPersist#48).
//!
//! Mirrors the Postgres impl with SQLite-dialect translations:
//!
//! - `NOW()` → `datetime('now')` / `datetime('now', '-<n> seconds')`
//! - `INTERVAL '30 days'` → `datetime('now', '-30 days')` (precomputed
//!   as `datetime('now', '-<n> seconds')` via the integer-seconds
//!   knob from [`ArchiveWindow::Custom`])
//! - Schema-prefix tables use the flat-prefix SQLite convention
//!   (`cirisgraph_telemetry_metrics`, `cirislens_secrets_access_log`,
//!   `cirislens_incident_records`, `federation_keys`).
//!
//! VACUUM in SQLite rebuilds the DB file and can take a while on
//! large databases. The impl runs `VACUUM; ANALYZE;` via
//! `tokio::task::spawn_blocking` to keep the runtime responsive
//! (the rusqlite `Connection` is `!Send` so we can't `.await`
//! across it without the spawn_blocking).
#![allow(clippy::redundant_closure_call)]
// v3.14.0 (CIRISPersist#158) — inline-sync rewrite of all
// tokio::task::spawn_blocking sites uses (closure)() to invoke
// the closure inline. Clippy's redundant_closure_call lint flags
// this; we allow it because the mechanical transformation kept
// each closure's typed return signature load-bearing for error
// propagation and any other refactor would be a much larger diff.
// each closure's typed return signature load-bearing for error

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::Connection;

pub use crate::store::sqlite_erasure_floor::{
    wal_ceiling_bytes, WAL_CEILING_BYTES, WAL_CEILING_ENV,
};

use crate::federation::FreeBytesSource;

use super::service::MaintenanceService;
use super::types::{
    ArchiveReport, ArchiveWindow, MaintenanceReport, PruneReport, RetentionPolicy,
    RetentionPolicyRow, RetentionReport, StoreFootprint, VacuumReport,
};
use super::Error;

/// v1.2.0 (CIRISPersist#48) — SQLite-backed
/// [`MaintenanceService`](super::MaintenanceService) impl.
pub struct SqliteMaintenanceBackend {
    conn: Arc<Mutex<Connection>>,
    /// CIRISPersist#1319 — where `maintain` reads free disk space before a
    /// VACUUM. `None` on a build with no source (a node host installs its
    /// own with [`Self::with_free_bytes_source`]); a VACUUM then runs with no
    /// space check, as before.
    free: Option<Arc<dyn FreeBytesSource>>,
}

/// How many times `maintain` asks for the log's truncation after a VACUUM
/// while a reader blocks it (each waits as [`crate::store::sqlite_erasure_floor::checkpoint`]
/// does). A truncation still blocked after the last is reported `blocked`
/// and retried from the write door.
const TRUNCATE_ATTEMPTS: usize = 4;

/// v63.0.0 — the freelist share of the file above which `maintain()`
/// runs a full `VACUUM` (a quarter of the pages are reclaimable).
pub const VACUUM_FREELIST_THRESHOLD: f64 = 0.25;

impl SqliteMaintenanceBackend {
    /// Construct from a shared connection handle.
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self {
            conn,
            free: default_free_source(),
        }
    }

    /// CIRISPersist#1319 — replace the free-space source (a node host's
    /// `storage.free-bytes`, or a test's stub).
    #[must_use]
    pub fn with_free_bytes_source(mut self, source: Arc<dyn FreeBytesSource>) -> Self {
        self.free = Some(source);
        self
    }

    /// v63.0.0 — the umbrella with a caller knob. Every call runs
    /// `PRAGMA optimize`; the full `VACUUM; ANALYZE;` runs only when
    /// `force_vacuum` is set or `freelist_count / page_count` exceeds
    /// [`VACUUM_FREELIST_THRESHOLD`]. A Samsung SM-G998U measured the
    /// old always-VACUUM at 3.5 s and 300 MB per call. The report's
    /// `vacuum.vacuumed` / `vacuum.optimized` say which ran.
    pub async fn maintain_with(&self, force_vacuum: bool) -> Result<MaintenanceReport, Error> {
        let started_at = crate::host::clock::now();
        let started = crate::host::clock::monotonic_now();
        let vacuum = self.optimize_or_vacuum(force_vacuum).await?;
        let archive = self
            .archive_expired(ArchiveWindow::SubstrateDefault)
            .await?;
        let footprint = self.footprint(true);
        let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        Ok(MaintenanceReport {
            vacuum,
            archive,
            started_at,
            elapsed_ms,
            footprint,
        })
    }

    /// CIRISPersist#1319 — the store's footprint on disk now. `with_temp`
    /// also lists the temporary directory for SQLite's `etilqs_*` files.
    pub fn footprint(&self, with_temp: bool) -> StoreFootprint {
        store_footprint(&self.conn.lock(), with_temp)
    }

    async fn optimize_or_vacuum(&self, force_vacuum: bool) -> Result<VacuumReport, Error> {
        let conn = self.conn.clone();
        let free_src = self.free.clone();
        let key = Arc::as_ptr(&conn) as usize;
        let started = crate::host::clock::monotonic_now();
        let run = (move || -> Result<(VacuumRun, &'static str), Error> {
            let guard = conn.lock();
            // CIRISPersist#1319 — a log past the ceiling is truncated before
            // anything else: it is the fault, and a VACUUM on top of it
            // would double it.
            let mut run = wal_stage(key, &guard);
            let free: i64 = guard
                .query_row("PRAGMA freelist_count", [], |r| r.get(0))
                .map_err(|e| map_sqlite_error(e, "freelist_count"))?;
            let pages: i64 = guard
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .map_err(|e| map_sqlite_error(e, "page_count"))?;
            let over = pages > 0 && (free as f64) / (pages as f64) > VACUUM_FREELIST_THRESHOLD;
            let mut vacuum = force_vacuum || over;
            if vacuum {
                vacuum = run.admit_vacuum(&guard, free_src.as_deref())?;
            }
            if vacuum {
                vacuum = vacuum_and_analyze(&guard, &mut run)?;
            }
            let version: String = guard
                .query_row("SELECT sqlite_version()", [], |r| r.get(0))
                .map_err(|e| map_sqlite_error(e, "sqlite_version"))?;
            let statistics = match (statistics_plan(&version), vacuum) {
                (StatisticsPlan::OptimizeAllTables, _) => {
                    // `optimize=0x10002` is "analyze, and consider ALL
                    // tables" (0x10000 all tables, 0x02 run the ANALYZE).
                    // Plain `PRAGMA optimize` looks only at the tables THIS
                    // connection's planner has used, and this is the
                    // writer: the tables the reader pool queries would
                    // never be re-analyzed, and the full ANALYZE now runs
                    // only with a VACUUM, so their statistics would go
                    // stale.
                    guard
                        .execute_batch("PRAGMA optimize=0x10002;")
                        .map_err(|e| map_sqlite_error(e, "PRAGMA optimize"))?;
                    "optimize_all"
                }
                // The VACUUM arm's ANALYZE above is the full one.
                (StatisticsPlan::BoundedAnalyze, true) => "vacuum_analyze",
                (StatisticsPlan::BoundedAnalyze, false) => {
                    // A SQLite below 3.46 (macOS ships 3.43; the non-Android
                    // builds link the system libsqlite3) ignores the
                    // all-tables bit, so analyze every table, bounded:
                    // `analysis_limit` (3.32) caps the rows each index scan
                    // reads. The caller's limit is put back afterwards.
                    let held: i64 = guard
                        .query_row("PRAGMA analysis_limit", [], |r| r.get(0))
                        .map_err(|e| map_sqlite_error(e, "analysis_limit"))?;
                    let ran = guard
                        .execute_batch("PRAGMA analysis_limit=400; ANALYZE;")
                        .map_err(|e| map_sqlite_error(e, "ANALYZE"));
                    guard
                        .execute_batch(&format!("PRAGMA analysis_limit={held};"))
                        .map_err(|e| map_sqlite_error(e, "analysis_limit restore"))?;
                    ran?;
                    "analyze_bounded"
                }
            };
            if vacuum || run.skipped.is_some_and(|r| r.starts_with("free_space")) {
                // CIRISPersist#1319 — a skipped VACUUM for want of space still
                // truncates: the log is the one thing maintain can give back.
                // The VACUUM wrote the whole database
                // into the -wal; reset it now, not at some later quiet moment.
                run.truncate(key, &guard);
            }
            run.finish(&guard);
            Ok((run, statistics))
        })();
        let (run, statistics) = run?;
        let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        Ok(run.report(elapsed_ms, statistics))
    }
}

/// What the WAL bound did in one `maintain` / `vacuum_substrate` call.
struct VacuumRun {
    vacuumed: bool,
    skipped: Option<&'static str>,
    truncation: &'static str,
    wal_before: u64,
    wal_after: u64,
    /// The -wal is past the ceiling and the truncation did not clear it.
    wal_over: bool,
    space_needed: u64,
    space_free: Option<u64>,
}

/// The first step of a call: read the -wal, and truncate it when it is past
/// the ceiling (CIRISPersist#1319).
fn wal_stage(key: usize, conn: &Connection) -> VacuumRun {
    use crate::store::sqlite_erasure_floor as floor;
    let wal_before = floor::wal_file_bytes(conn);
    let mut truncation = "";
    let mut wal_over = false;
    if wal_before > floor::wal_ceiling_bytes() {
        truncation = floor::checkpoint(key, conn, false, true).word();
        wal_over = floor::wal_file_bytes(conn) > floor::wal_ceiling_bytes();
    }
    VacuumRun {
        vacuumed: false,
        skipped: None,
        truncation,
        wal_before,
        wal_after: wal_before,
        wal_over,
        space_needed: 0,
        space_free: None,
    }
}

impl VacuumRun {
    /// Whether a due VACUUM may start: not while the -wal is over the
    /// ceiling and a truncation could not clear it (a blocked checkpoint
    /// would otherwise let each VACUUM add a database's worth to the log),
    /// and not without room for the temporary copy and the log
    /// (CIRISPersist#1319). `force_vacuum` overrides neither.
    fn admit_vacuum(
        &mut self,
        conn: &Connection,
        free: Option<&dyn FreeBytesSource>,
    ) -> Result<bool, Error> {
        if self.wal_over {
            self.skip("wal_over_ceiling");
            return Ok(false);
        }
        match check_space(conn, free)? {
            Space::NotChecked => {}
            Space::Enough { needed, free } => {
                self.space_needed = needed;
                self.space_free = Some(free);
            }
            Space::Short { needed, free } => {
                self.space_needed = needed;
                self.space_free = Some(free);
                self.skip("free_space_low");
                return Ok(false);
            }
            Space::Unknown { needed } => {
                self.space_needed = needed;
                self.skip("free_space_unknown");
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn skip(&mut self, reason: &'static str) {
        tracing::warn!(
            reason,
            wal_bytes = self.wal_after,
            space_needed_bytes = self.space_needed,
            space_free_bytes = ?self.space_free,
            "maintain: a due VACUUM was skipped; PRAGMA optimize and archiving still run \
             (CIRISPersist#1319)"
        );
        self.skipped = Some(reason);
    }

    /// Truncate the log after a VACUUM.
    fn truncate(&mut self, key: usize, conn: &Connection) {
        // An in-memory database has no log to reset.
        if crate::store::sqlite_erasure_floor::main_file(conn).is_none() {
            return;
        }
        // A reader that began before the log was written back keeps a frame
        // for as long as its one query runs, and the truncation waits for it
        // only briefly. Once the log is written back, later readers read the
        // database file and hold nothing, so asking again soon after succeeds
        // unless a reader holds a snapshot open. `maintain` is a background
        // job and can afford the few short waits; the write door cannot, and
        // still asks once.
        use crate::store::sqlite_erasure_floor::{checkpoint, Truncation};
        let mut got = checkpoint(key, conn, false, true);
        for _ in 1..TRUNCATE_ATTEMPTS {
            if got != Truncation::Blocked {
                break;
            }
            got = checkpoint(key, conn, false, true);
        }
        self.truncation = got.word();
    }

    fn finish(&mut self, conn: &Connection) {
        self.wal_after = crate::store::sqlite_erasure_floor::wal_file_bytes(conn);
    }

    fn report(self, elapsed_ms: u32, statistics: &str) -> VacuumReport {
        VacuumReport {
            dialect: "sqlite".to_owned(),
            elapsed_ms,
            vacuumed: self.vacuumed,
            optimized: statistics == "optimize_all",
            statistics: statistics.to_owned(),
            skipped_reason: self.skipped.map(str::to_owned),
            wal_truncation: self.truncation.to_owned(),
            wal_bytes_before: self.wal_before,
            wal_bytes_after: self.wal_after,
            space_needed_bytes: self.space_needed,
            space_free_bytes: self.space_free,
        }
    }
}

/// CIRISPersist#1319 — the database, -wal and -shm files of `conn`'s main
/// database, and (when asked) the temporary files SQLite left visible. An
/// in-memory database has no files: all zeros.
pub(crate) fn store_footprint(conn: &Connection, with_temp: bool) -> StoreFootprint {
    use crate::store::sqlite_erasure_floor::{file_bytes, main_file, sibling};
    let pragma = |name: &str| -> u64 {
        conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0))
            .map_or(0, |v| v.max(0) as u64)
    };
    let free_inside = pragma("freelist_count").saturating_mul(pragma("page_size"));
    let mut fp = match main_file(conn) {
        None => StoreFootprint::default(),
        Some(db) => StoreFootprint::of(
            file_bytes(&db),
            file_bytes(&sibling(&db, "-wal")),
            file_bytes(&sibling(&db, "-shm")),
            if with_temp { temp_files_bytes(conn) } else { 0 },
        ),
    };
    fp.free_inside_bytes = free_inside;
    fp
}

/// CIRISPersist#1319 — the cheap space read (`Engine::store_space`): the
/// footprint without the temporary directory listing, over a READER, giving
/// up after a short wait when every reader is busy.
pub(crate) async fn store_space(
    b: &crate::store::sqlite::SqliteBackend,
) -> Result<StoreFootprint, Error> {
    b.read_within(std::time::Duration::from_millis(250), |c| {
        store_footprint(c, false)
    })
    .await
    .ok_or_else(|| {
        Error::Backend("store_space: every reader is busy; try again shortly".to_owned())
    })
}

/// The bytes of `etilqs_*` files in the temporary directory. Another SQLite
/// process's files count too: the directory is shared, and the number is a
/// best reading.
fn temp_files_bytes(conn: &Connection) -> u64 {
    let Ok(dir) = std::fs::read_dir(crate::store::sqlite_temp::directory(conn)) else {
        return 0;
    };
    dir.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("etilqs_"))
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .fold(0, u64::saturating_add)
}

/// The free-space source a build has without being told: `statvfs` on a
/// native host build, the host ABI's volume reading on a node build, none on
/// a bare `sqlite` build. `host` decides where both features are on: a native
/// build has an operating system to ask and may have no ABI host installed,
/// and a feature that is only added must not change what it reads.
fn default_free_source() -> Option<Arc<dyn FreeBytesSource>> {
    #[cfg(feature = "host")]
    {
        Some(Arc::new(crate::federation::StatvfsFreeBytes))
    }
    #[cfg(all(feature = "host-abi", not(feature = "host")))]
    {
        Some(Arc::new(crate::host::abi::AbiFreeBytes))
    }
    #[cfg(not(any(feature = "host", feature = "host-abi")))]
    {
        None
    }
}

/// What the free-space check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// No check applies: an in-memory database, or a build with no source.
    NotChecked,
    Enough {
        needed: u64,
        free: u64,
    },
    Short {
        needed: u64,
        free: u64,
    },
    /// The source could not say. **A VACUUM is skipped:** it is optional
    /// work whose failure is a full disk, and the next maintain asks again;
    /// a source that cannot answer is not licence to risk the volume.
    Unknown {
        needed: u64,
    },
}

/// The room a full VACUUM needs: a copy of the live pages in SQLite's
/// temporary directory and the rebuilt database again in the -wal, each with
/// a margin (a tenth and 16 MiB). On one filesystem the two are summed.
fn vacuum_needs(live: u64, temp_in_memory: bool) -> (u64, u64) {
    let each = live
        .saturating_add(live / 10)
        .saturating_add(16 * 1024 * 1024);
    (each, if temp_in_memory { 0 } else { each })
}

fn check_space(conn: &Connection, free: Option<&dyn FreeBytesSource>) -> Result<Space, Error> {
    let Some(db) = crate::store::sqlite_erasure_floor::main_file(conn) else {
        return Ok(Space::NotChecked);
    };
    let Some(src) = free else {
        return Ok(Space::NotChecked);
    };
    let pragma = |name: &str| -> Result<i64, Error> {
        conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
            .map_err(|e| map_sqlite_error(e, name))
    };
    let live = (pragma("page_count")? - pragma("freelist_count")?).max(0) as u64
        * pragma("page_size")?.max(0) as u64;
    // temp_store 2 = MEMORY: no temporary file, no disk needed for the copy.
    let (need_db, need_tmp) = vacuum_needs(live, pragma("temp_store")? == 2);
    let db_dir = db
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(
            || std::path::PathBuf::from("."),
            std::path::Path::to_path_buf,
        );
    let tmp_dir = crate::store::sqlite_temp::directory(conn);
    // One volume or two? Only the source can say, and only a source that is
    // CERTAIN they are two answers `false`. Anything else (one, or not
    // known) checks the SUM on the database's volume AND the temporary copy
    // alone on the temporary directory's: on one volume the second check can
    // never fail where the first passed, and on two it still sees a full
    // temp volume. A free-byte comparison would not do: a write between two
    // readings makes one volume read as two.
    let wants: Vec<(std::path::PathBuf, u64)> = if need_tmp == 0 {
        vec![(db_dir, need_db)]
    } else if src.same_volume(&db_dir, &tmp_dir) {
        vec![
            (db_dir, need_db.saturating_add(need_tmp)),
            (tmp_dir, need_tmp),
        ]
    } else {
        vec![(db_dir, need_db), (tmp_dir, need_tmp)]
    };
    // What the run needs in all, each need once.
    let total: u64 = need_db.saturating_add(need_tmp);
    let mut tightest: Option<(u64, u64)> = None;
    for (dir, needed) in &wants {
        match src.free_bytes(dir) {
            Err(_) => return Ok(Space::Unknown { needed: total }),
            Ok(free) if free < *needed => {
                return Ok(Space::Short {
                    needed: *needed,
                    free,
                })
            }
            Ok(free) => {
                if tightest.is_none_or(|(_, f)| free < f) {
                    tightest = Some((*needed, free));
                }
            }
        }
    }
    let (_, free) = tightest.unwrap_or((total, u64::MAX));
    Ok(Space::Enough {
        needed: total,
        free,
    })
}

/// `VACUUM; ANALYZE;`. `Ok(false)` when another connection held the database
/// (the call is skipped as `"busy"`, not failed: the next maintain retries).
fn vacuum_and_analyze(conn: &Connection, run: &mut VacuumRun) -> Result<bool, Error> {
    match conn.execute_batch("VACUUM;") {
        Ok(()) => {}
        Err(rusqlite::Error::SqliteFailure(e, _))
            if matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            run.skip("busy");
            return Ok(false);
        }
        Err(e) => return Err(map_sqlite_error(e, "VACUUM")),
    }
    conn.execute_batch("ANALYZE;")
        .map_err(|e| map_sqlite_error(e, "ANALYZE"))?;
    run.vacuumed = true;
    Ok(true)
}

/// How `maintain()` refreshes planner statistics on this SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatisticsPlan {
    /// 3.46.0 and above: `PRAGMA optimize=0x10002` (all tables).
    OptimizeAllTables,
    /// Below 3.46.0 (or an unreadable version): `PRAGMA analysis_limit=400;
    /// ANALYZE;`, a bounded analyze of every table.
    BoundedAnalyze,
}

/// The plan for a `sqlite_version()` string such as `"3.43.2"`: a pure
/// function of the version, so both arms are tested whichever SQLite CI
/// links. A version that does not parse takes the bounded analyze, which
/// every SQLite since 3.32 runs.
#[must_use]
pub fn statistics_plan(version: &str) -> StatisticsPlan {
    let mut parts = version.trim().split('.').map(|p| p.parse::<u32>());
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= (3, 46) => {
            StatisticsPlan::OptimizeAllTables
        }
        _ => StatisticsPlan::BoundedAnalyze,
    }
}

fn map_sqlite_error(e: rusqlite::Error, op: &str) -> Error {
    Error::Backend(format!("{op}: {e}"))
}

/// CIRISPersist#1389 — the keys that ended `seconds` before `now` or earlier go: how many did.
/// **One that a line which stays names is kept**, as the foreign keys have it: whose key signed a
/// revocation, or noted a contradiction. One such key failed the statement for all of them, and the
/// upkeep with it, at every call from then on.
///
/// # Errors
/// SQLite's.
#[doc(hidden)]
pub fn delete_ended_keys(
    conn: &Connection,
    now: DateTime<Utc>,
    seconds: i64,
) -> rusqlite::Result<usize> {
    const ENDED: &str =
        "FROM federation_keys WHERE valid_until IS NOT NULL AND julianday(valid_until) < julianday(?1, ?2)";
    let by = [now.to_rfc3339(), format!("-{seconds} seconds")];
    let is_named = |e: &rusqlite::Error| {
        e.sqlite_error()
            .is_some_and(|e| e.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY)
    };
    match conn.execute(&format!("DELETE {ENDED}"), by.clone()) {
        Err(e) if is_named(&e) => {}
        done => return done,
    }
    // Each by itself, and again as long as one goes: a key can be named by one that goes after it.
    let mut gone = 0;
    loop {
        let ended: Vec<String> = conn
            .prepare(&format!("SELECT key_id {ENDED}"))?
            .query_map(by.clone(), |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let before = gone;
        for key in ended {
            match conn.execute("DELETE FROM federation_keys WHERE key_id = ?1", [key]) {
                Err(e) if is_named(&e) => {}
                done => gone += done?,
            }
        }
        if gone == before {
            return Ok(gone);
        }
    }
}

fn fixed_seconds(window: ArchiveWindow, default_days: i64) -> i64 {
    match window {
        ArchiveWindow::SubstrateDefault => default_days * 86_400,
        ArchiveWindow::Custom { seconds } => seconds as i64,
    }
}

impl MaintenanceService for SqliteMaintenanceBackend {
    async fn vacuum_substrate(&self) -> Result<VacuumReport, Error> {
        let conn = self.conn.clone();
        let free_src = self.free.clone();
        let key = Arc::as_ptr(&conn) as usize;
        let started = crate::host::clock::monotonic_now();
        let run = (move || -> Result<VacuumRun, Error> {
            let guard = conn.lock();
            let mut run = wal_stage(key, &guard);
            // VACUUM rebuilds the file; ANALYZE refreshes the stat1
            // tables; the -wal the rebuild filled is then truncated
            // (CIRISPersist#1319).
            if (run.admit_vacuum(&guard, free_src.as_deref())?
                && vacuum_and_analyze(&guard, &mut run)?)
                || run.skipped.is_some_and(|r| r.starts_with("free_space"))
            {
                run.truncate(key, &guard);
            }
            run.finish(&guard);
            Ok(run)
        })()?;
        let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let statistics = if run.vacuumed { "vacuum_analyze" } else { "" };
        Ok(run.report(elapsed_ms, statistics))
    }

    async fn archive_expired(&self, window: ArchiveWindow) -> Result<ArchiveReport, Error> {
        let secrets_secs = fixed_seconds(window, 30);
        let incidents_secs = fixed_seconds(window, 90);
        let federation_secs = fixed_seconds(window, 180);
        // Telemetry: SubstrateDefault uses the producer-set
        // `expires_at`; Custom mode applies a wholesale
        // `observed_at < now - secs` cutoff.
        let telemetry_custom_secs = match window {
            ArchiveWindow::SubstrateDefault => None,
            ArchiveWindow::Custom { seconds } => Some(seconds as i64),
        };

        let conn = self.conn.clone();
        let report = (move || -> Result<ArchiveReport, Error> {
            let guard = conn.lock();
            let mut per_module: HashMap<String, usize> = HashMap::new();
            let mut total: usize = 0;

            // Note on datetime comparisons: rows in these tables
            // are stored in a mix of RFC3339 (`T` separator,
            // micros suffix) and SQLite-default
            // (`YYYY-MM-DD HH:MM:SS` space separator) formats.
            // Direct `<` string compare is unsafe across the two
            // shapes (space < `T` lexicographically). We use
            // `julianday()` which parses both and gives a single
            // numeric scalar that's safe to compare against
            // `julianday('now')` regardless of input format.

            // ── telemetry ─────────────────────────────────────────
            let telemetry_n = match telemetry_custom_secs {
                None => guard
                    .execute(
                        "DELETE FROM cirisgraph_telemetry_metrics \
                         WHERE julianday(expires_at) < julianday('now')",
                        [],
                    )
                    .map_err(|e| map_sqlite_error(e, "DELETE telemetry"))?,
                Some(secs) => {
                    let cutoff = format!("-{secs} seconds");
                    guard
                        .execute(
                            "DELETE FROM cirisgraph_telemetry_metrics \
                             WHERE julianday(observed_at) < julianday('now', ?1)",
                            [cutoff],
                        )
                        .map_err(|e| map_sqlite_error(e, "DELETE telemetry (custom)"))?
                }
            };
            per_module.insert("telemetry".to_owned(), telemetry_n);
            total += telemetry_n;

            // ── secrets access_log ────────────────────────────────
            let secrets_cutoff = format!("-{secrets_secs} seconds");
            let secrets_n = guard
                .execute(
                    "DELETE FROM cirislens_secrets_access_log \
                     WHERE julianday(created_at) < julianday('now', ?1)",
                    [secrets_cutoff],
                )
                .map_err(|e| map_sqlite_error(e, "DELETE secrets access_log"))?;
            per_module.insert("secrets_access_log".to_owned(), secrets_n);
            total += secrets_n;

            // ── incidents (closed) ────────────────────────────────
            let incidents_cutoff = format!("-{incidents_secs} seconds");
            let incidents_n = guard
                .execute(
                    "DELETE FROM cirislens_incident_records \
                     WHERE state = 'closed' \
                       AND julianday(last_seen_at) < julianday('now', ?1)",
                    [incidents_cutoff],
                )
                .map_err(|e| map_sqlite_error(e, "DELETE incidents"))?;
            per_module.insert("incidents".to_owned(), incidents_n);
            total += incidents_n;

            // ── federation_keys (expired by valid_until) ──────────
            let now = crate::host::clock::now();
            let federation_n = delete_ended_keys(&guard, now, federation_secs)
                .map_err(|e| map_sqlite_error(e, "DELETE federation_keys"))?;
            per_module.insert("federation_keys_expired".to_owned(), federation_n);
            total += federation_n;

            Ok(ArchiveReport {
                per_module,
                total_removed: total,
            })
        })()?;
        Ok(report)
    }

    async fn prune_audit_chain(
        &self,
        _tenant: &str,
        _before: DateTime<Utc>,
    ) -> Result<PruneReport, Error> {
        // v1.2.0 stub — mirrors the PG impl. Counter-RII
        // review-window dependency (CIRISAgent#760) blocks the real
        // semantics.
        Ok(PruneReport {
            entries_removed: 0,
            new_anchor_id: None,
        })
    }

    async fn maintain(&self) -> Result<MaintenanceReport, Error> {
        self.maintain_with(false).await
    }

    // ── Retention (CIRISPersist#209) ───────────────────────────────

    async fn set_retention(
        &self,
        table_name: String,
        policy: RetentionPolicy,
    ) -> Result<(), Error> {
        crate::maintenance::validate_sql_identifier(&table_name)?;
        crate::maintenance::validate_sql_identifier(&policy.time_column)?;
        let conn = self.conn.clone();
        let updated = crate::host::clock::now().to_rfc3339();
        (move || -> Result<(), rusqlite::Error> {
            let g = conn.lock();
            g.execute(
                "INSERT INTO retention_policies \
                    (table_name, time_column, min_keep_secs, pressure_trigger_bytes, \
                     pressure_target_bytes, interval_secs, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(table_name) DO UPDATE SET \
                    time_column = excluded.time_column, \
                    min_keep_secs = excluded.min_keep_secs, \
                    pressure_trigger_bytes = excluded.pressure_trigger_bytes, \
                    pressure_target_bytes = excluded.pressure_target_bytes, \
                    interval_secs = excluded.interval_secs, \
                    updated_at = excluded.updated_at",
                rusqlite::params![
                    table_name,
                    policy.time_column,
                    policy.min_keep_secs as i64,
                    policy.pressure_trigger_bytes.map(|v| v as i64),
                    policy.pressure_target_bytes.map(|v| v as i64),
                    policy.interval_secs as i64,
                    updated,
                ],
            )?;
            Ok(())
        })()
        .map_err(|e| map_sqlite_error(e, "set_retention"))
    }

    async fn get_retention(&self, table_name: &str) -> Result<Option<RetentionPolicy>, Error> {
        let conn = self.conn.clone();
        let name = table_name.to_owned();
        (move || -> Result<Option<RetentionPolicy>, rusqlite::Error> {
            let g = conn.lock();
            match g.query_row(
                "SELECT time_column, min_keep_secs, pressure_trigger_bytes, \
                    pressure_target_bytes, interval_secs \
                 FROM retention_policies WHERE table_name = ?1",
                [&name],
                sqlite_row_to_retention_policy,
            ) {
                Ok(p) => Ok(Some(p)),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
                Err(e) => Err(e),
            }
        })()
        .map_err(|e| map_sqlite_error(e, "get_retention"))
    }

    async fn list_retention(&self) -> Result<Vec<RetentionPolicyRow>, Error> {
        let conn = self.conn.clone();
        (move || -> Result<Vec<RetentionPolicyRow>, rusqlite::Error> {
            let g = conn.lock();
            let mut stmt = g.prepare(
                "SELECT table_name, time_column, min_keep_secs, pressure_trigger_bytes, \
                    pressure_target_bytes, interval_secs \
                 FROM retention_policies ORDER BY table_name",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(RetentionPolicyRow {
                    table_name: row.get("table_name")?,
                    policy: sqlite_row_to_retention_policy(row)?,
                })
            })?;
            rows.collect()
        })()
        .map_err(|e| map_sqlite_error(e, "list_retention"))
    }

    async fn run_retention(&self, now: DateTime<Utc>) -> Result<Vec<RetentionReport>, Error> {
        let policies = self.list_retention().await?;
        let conn = self.conn.clone();
        (move || -> Result<Vec<RetentionReport>, rusqlite::Error> {
            let g = conn.lock();
            // CIRISPersist#1319 — the files on disk, reported beside the
            // database size. The pressure trigger below reads the
            // DATABASE's size only: deleting rows cannot shrink a -wal, so
            // a big log must never make a sweep delete rows.
            let footprint = store_footprint(&g, false);
            let mut reports = Vec::with_capacity(policies.len());
            for row in policies {
                // Defense in depth — these reach DELETE SQL un-bindable.
                if crate::maintenance::validate_sql_identifier(&row.table_name).is_err()
                    || crate::maintenance::validate_sql_identifier(&row.policy.time_column).is_err()
                {
                    continue; // skip a malformed stored row rather than inject
                }
                // SQLite db size = page_count × page_size.
                let page_count: i64 = g.query_row("PRAGMA page_count", [], |r| r.get(0))?;
                let page_size: i64 = g.query_row("PRAGMA page_size", [], |r| r.get(0))?;
                let db_size = (page_count.max(0) as u64) * (page_size.max(0) as u64);
                let cutoff =
                    (now - chrono::Duration::seconds(row.policy.min_keep_secs as i64)).to_rfc3339();
                let pressure_gated = row.policy.pressure_trigger_bytes.is_some()
                    && row.policy.pressure_target_bytes.is_some();
                let do_sweep = match row.policy.pressure_trigger_bytes {
                    Some(trigger) if pressure_gated => db_size >= trigger,
                    _ => true,
                };
                let mut swept = false;
                let mut rows_deleted = 0usize;
                let mut exhausted = false;
                if do_sweep {
                    // Validated identifiers; cutoff is bound.
                    let sql = format!(
                        "DELETE FROM {} WHERE {} < ?1",
                        row.table_name, row.policy.time_column
                    );
                    rows_deleted = g.execute(&sql, rusqlite::params![cutoff])?;
                    swept = true;
                    if let (true, Some(target)) = (pressure_gated, row.policy.pressure_target_bytes)
                    {
                        let pc: i64 = g.query_row("PRAGMA page_count", [], |r| r.get(0))?;
                        let ps: i64 = g.query_row("PRAGMA page_size", [], |r| r.get(0))?;
                        exhausted = (pc.max(0) as u64) * (ps.max(0) as u64) >= target;
                    }
                }
                reports.push(RetentionReport {
                    table_name: row.table_name,
                    swept,
                    rows_deleted,
                    db_size_bytes: db_size,
                    exhausted,
                    footprint,
                });
            }
            Ok(reports)
        })()
        .map_err(|e| map_sqlite_error(e, "run_retention"))
    }
}

fn sqlite_row_to_retention_policy(row: &rusqlite::Row<'_>) -> rusqlite::Result<RetentionPolicy> {
    Ok(RetentionPolicy {
        min_keep_secs: row.get::<_, i64>("min_keep_secs")?.max(0) as u64,
        time_column: row.get("time_column")?,
        pressure_trigger_bytes: row
            .get::<_, Option<i64>>("pressure_trigger_bytes")?
            .map(|v| v.max(0) as u64),
        pressure_target_bytes: row
            .get::<_, Option<i64>>("pressure_target_bytes")?
            .map(|v| v.max(0) as u64),
        interval_secs: row.get::<_, i64>("interval_secs")?.max(0) as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::sqlite::SqliteBackend;
    use crate::store::Backend;
    use chrono::Duration;
    use rusqlite::params;
    use uuid::Uuid;

    async fn fresh_backend() -> (SqliteBackend, SqliteMaintenanceBackend) {
        let backend = SqliteBackend::open_in_memory().await.unwrap();
        backend.run_migrations().await.unwrap();
        let svc = SqliteMaintenanceBackend::new(backend.conn_handle());
        (backend, svc)
    }

    fn fmt(dt: DateTime<Utc>) -> String {
        dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    }

    /// v1.2.0 (CIRISPersist#48) Test 1 — VACUUM succeeds on a
    /// freshly-migrated in-memory DB.
    #[tokio::test]
    async fn maintenance_vacuum_runs_clean() {
        let (_b, svc) = fresh_backend().await;
        let report = svc.vacuum_substrate().await.expect("vacuum");
        assert_eq!(report.dialect, "sqlite");
        // VACUUM on a fresh empty DB is essentially instant on
        // modern hardware; assert it ran (non-panic) rather than a
        // strict time floor. CI runners can clock 0ms.
        let _ = report.elapsed_ms;
    }

    /// CIRISPersist#209 — retention CRUD + the pressure-gated sweep: flat
    /// drop deletes rows past `min_keep`; pressure-gated below the trigger
    /// is a total no-op; an injection-shaped table name is rejected.
    #[tokio::test]
    async fn retention_crud_sweep_and_injection_guard() {
        let (backend, svc) = fresh_backend().await;
        let conn = backend.conn_handle();
        {
            let g = conn.lock();
            g.execute_batch("CREATE TABLE ret_test (ts TEXT NOT NULL, v INTEGER);")
                .unwrap();
        }
        let now = Utc::now();
        let insert = |ts: DateTime<Utc>, v: i64| {
            let g = conn.lock();
            g.execute(
                "INSERT INTO ret_test (ts, v) VALUES (?1, ?2)",
                params![fmt(ts), v],
            )
            .unwrap();
        };
        insert(now - Duration::days(40), 1); // past the 30d floor
        insert(now - Duration::days(20), 2); // within the floor
        insert(now - Duration::hours(1), 3); // recent

        let flat = RetentionPolicy {
            min_keep_secs: 30 * 86_400,
            time_column: "ts".into(),
            pressure_trigger_bytes: None,
            pressure_target_bytes: None,
            interval_secs: 4 * 3_600,
        };
        svc.set_retention("ret_test".into(), flat).await.unwrap();
        assert_eq!(
            svc.get_retention("ret_test")
                .await
                .unwrap()
                .unwrap()
                .min_keep_secs,
            30 * 86_400
        );
        assert_eq!(svc.list_retention().await.unwrap().len(), 1);

        // Flat sweep: only the 40d row is past the 30d floor.
        let reports = svc.run_retention(now).await.unwrap();
        let r = reports.iter().find(|r| r.table_name == "ret_test").unwrap();
        assert!(r.swept);
        assert_eq!(r.rows_deleted, 1);
        let remaining: i64 = {
            let g = conn.lock();
            g.query_row("SELECT COUNT(*) FROM ret_test", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(remaining, 2, "20d + recent rows kept (sacred floor)");

        // Pressure-gated below an unreachable trigger → no-op, even with
        // min_keep 0 (the floor would otherwise drop everything).
        let ten_tib: u64 = 10 * 1024 * 1024 * 1024 * 1024;
        let gated = RetentionPolicy {
            min_keep_secs: 0,
            time_column: "ts".into(),
            pressure_trigger_bytes: Some(ten_tib),
            pressure_target_bytes: Some(ten_tib / 2),
            interval_secs: 3_600,
        };
        svc.set_retention("ret_test".into(), gated).await.unwrap();
        let reports2 = svc.run_retention(now).await.unwrap();
        let r2 = reports2
            .iter()
            .find(|r| r.table_name == "ret_test")
            .unwrap();
        assert!(!r2.swept, "below pressure trigger → no churn");
        let still: i64 = {
            let g = conn.lock();
            g.query_row("SELECT COUNT(*) FROM ret_test", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(still, 2, "no deletions while below the trigger");

        // Injection guard: a non-identifier table name is rejected, and as
        // a PERMANENT error (InvalidArgument, not the retryable Backend) —
        // retrying the same identifier can never succeed.
        let err = svc
            .set_retention(
                "ret_test; DROP TABLE ret_test".into(),
                RetentionPolicy {
                    min_keep_secs: 0,
                    time_column: "ts".into(),
                    pressure_trigger_bytes: None,
                    pressure_target_bytes: None,
                    interval_secs: 1,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            "maintenance_invalid_argument",
            "injection-shaped identifier must be a permanent (non-retryable) error"
        );
    }

    /// v1.2.0 (CIRISPersist#48) Test 2 — archive_expired removes
    /// telemetry rows whose `expires_at` is in the past.
    #[tokio::test]
    async fn maintenance_archive_expired_telemetry() {
        let (backend, svc) = fresh_backend().await;
        let conn = backend.conn_handle();

        let observed = Utc::now() - Duration::hours(2);
        let expires = Utc::now() - Duration::hours(1);
        {
            let guard = conn.lock();
            guard
                .execute(
                    "INSERT INTO cirisgraph_telemetry_metrics (\
                        metric_id, metric_name, tenant_id, value, labels, \
                        observed_at, expires_at\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        Uuid::new_v4().to_string(),
                        "test.metric",
                        "tnt-mnt",
                        1.0f64,
                        "{}",
                        fmt(observed),
                        fmt(expires),
                    ],
                )
                .unwrap();
        }

        let report = svc
            .archive_expired(ArchiveWindow::SubstrateDefault)
            .await
            .expect("archive_expired");
        assert_eq!(report.per_module.get("telemetry").copied(), Some(1));
        assert!(report.total_removed >= 1);

        let guard = conn.lock();
        let remaining: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM cirisgraph_telemetry_metrics \
                 WHERE tenant_id = ?1",
                ["tnt-mnt"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }

    /// v1.2.0 (CIRISPersist#48) Test 3 — archive_expired removes
    /// secrets access_log rows past the 30-day default.
    #[tokio::test]
    async fn maintenance_archive_expired_secrets_access_log() {
        let (backend, svc) = fresh_backend().await;
        let conn = backend.conn_handle();

        let stale = Utc::now() - Duration::days(60);
        {
            let guard = conn.lock();
            guard
                .execute(
                    "INSERT INTO cirislens_secrets_access_log (\
                        secret_uuid, accessor, operation, action_type, \
                        purpose, success, error, trace_id, thought_id, created_at\
                     ) VALUES (NULL, ?1, 'store', NULL, NULL, 1, NULL, NULL, NULL, ?2)",
                    params!["test-accessor", fmt(stale)],
                )
                .unwrap();
        }

        let report = svc
            .archive_expired(ArchiveWindow::SubstrateDefault)
            .await
            .expect("archive_expired");
        assert_eq!(
            report.per_module.get("secrets_access_log").copied(),
            Some(1)
        );

        let guard = conn.lock();
        let remaining: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM cirislens_secrets_access_log \
                 WHERE accessor = ?1",
                ["test-accessor"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }

    /// v1.2.0 (CIRISPersist#48) Test 4 — maintain() umbrella runs
    /// both vacuum + archive in sequence.
    #[tokio::test]
    async fn maintenance_maintain_umbrella_runs_all() {
        let (backend, svc) = fresh_backend().await;
        let conn = backend.conn_handle();

        let observed = Utc::now() - Duration::hours(2);
        let expires = Utc::now() - Duration::hours(1);
        let stale_secrets = Utc::now() - Duration::days(60);
        let stale_incident = Utc::now() - Duration::days(180);
        {
            let guard = conn.lock();
            // 1 expired telemetry row.
            guard
                .execute(
                    "INSERT INTO cirisgraph_telemetry_metrics (\
                        metric_id, metric_name, tenant_id, value, labels, \
                        observed_at, expires_at\
                     ) VALUES (?1, 'umb.metric', 'tnt-umb', 1.0, '{}', ?2, ?3)",
                    params![Uuid::new_v4().to_string(), fmt(observed), fmt(expires),],
                )
                .unwrap();
            // 1 stale secrets access_log row.
            guard
                .execute(
                    "INSERT INTO cirislens_secrets_access_log (\
                        secret_uuid, accessor, operation, action_type, \
                        purpose, success, error, trace_id, thought_id, created_at\
                     ) VALUES (NULL, 'umb-acc', 'store', NULL, NULL, 1, NULL, NULL, NULL, ?1)",
                    params![fmt(stale_secrets)],
                )
                .unwrap();
            // 1 closed incident past 90 days.
            guard
                .execute(
                    "INSERT INTO cirislens_incident_records (\
                        incident_id, tenant_id, severity, category, title, \
                        description, correlation_keys, state, first_seen_at, \
                        last_seen_at, resolved_at, resolution_notes, occurrences, \
                        persist_row_hash\
                     ) VALUES (?1, 'tnt-umb', 'error', 'service_failure', \
                        'umbrella test', NULL, '[]', 'closed', ?2, ?2, ?2, NULL, 1, \
                        'h-stub')",
                    params![Uuid::new_v4().to_string(), fmt(stale_incident)],
                )
                .unwrap();
        }

        let report = svc.maintain().await.expect("maintain");
        assert_eq!(report.vacuum.dialect, "sqlite");
        assert!(report.archive.total_removed >= 3);
        assert_eq!(report.archive.per_module.get("telemetry").copied(), Some(1));
        assert_eq!(
            report.archive.per_module.get("secrets_access_log").copied(),
            Some(1)
        );
        assert_eq!(report.archive.per_module.get("incidents").copied(), Some(1));
    }

    /// v1.2.0 (CIRISPersist#48) Test 5 — prune_audit_chain is a
    /// stub that returns zero entries removed. Real prune semantics
    /// gated on CIRISAgent#760.
    #[tokio::test]
    async fn maintenance_prune_audit_chain_is_stub() {
        let (_b, svc) = fresh_backend().await;
        let report = svc
            .prune_audit_chain("any-tenant", Utc::now())
            .await
            .expect("prune");
        assert_eq!(report.entries_removed, 0);
        assert!(report.new_anchor_id.is_none());
    }
}
