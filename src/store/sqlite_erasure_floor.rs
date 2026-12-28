//! v62.0.5 — **the SQLite erasure floor's WAL truncation**
//! ([`SqliteBackend::write_erasing`](super::sqlite::SqliteBackend::write_erasing)),
//! and (CIRISPersist#1319) **the WAL bound** that reuses the same checkpoint.
//!
//! `secure_delete = ON` (the writer's pragma block) zeroes a deleted cell and
//! a freed page in the page itself; the old page images stay in the -wal
//! until it is truncated. An erasure write owes the store one
//! `PRAGMA wal_checkpoint(TRUNCATE)`, which the write door runs on the
//! writer once the erasure has committed ([`owe`], [`owed`], [`checkpoint`]).
//! A truncation a reader's snapshot blocks stays owed, and the door retries
//! after the next write.
//!
//! **The WAL bound (CIRISPersist#1319).** `journal_size_limit` only acts when
//! the WAL is reset, and under short overlapping reads it is never reset: a
//! full `VACUUM` writes the whole database into the -wal, and the file kept
//! that size. Three callers now ask the same checkpoint to truncate it:
//!
//! 1. `maintain` / `vacuum_substrate`, after every VACUUM;
//! 2. the write door, when the -wal has passed [`wal_ceiling_bytes`]. The
//!    door reads the file's size on every [`WAL_CHECK_EVERY`]-th write of
//!    that store, not on each (one relaxed atomic increment per write, one
//!    `stat` per 64);
//! 3. the door's retry of a truncation a reader blocked, at most once per
//!    [`WAL_RETRY_SECS`], so a long reader costs one short wait per interval
//!    and not one per write.
//!
//! The erasure debt and the WAL debt are separate marks on the same store:
//! [`owed`] and `erasure_floor_pending` answer for the erasure alone, and a
//! clean truncation pays both.
//!
//! The owed mark is keyed by the writer's handle (its address), not held on
//! a `SqliteBackend`: the views `from_handles` builds share one writer, and
//! any of them may erase or retry.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use rusqlite::Connection;

use crate::host::clock::{monotonic_now, Instant};

/// Any store owes a truncation; the fast path of every write reads only this.
static ANY: AtomicBool = AtomicBool::new(false);
static OWED: Mutex<Option<HashMap<usize, Debt>>> = Mutex::new(None);
/// The writes each store's door has seen, by the writer's key: every
/// [`WAL_CHECK_EVERY`]-th write of ONE store reads that store's -wal size. A
/// count shared by the process would let one of two stores land on the other
/// counts every time and never be read. A store takes its counter once, when
/// a view of it is built ([`wal_tick`]); a write locks nothing.
static TICKS: Mutex<Option<HashMap<usize, std::sync::Weak<AtomicU64>>>> = Mutex::new(None);

/// The write counter of the store whose writer is `key`: the same one for
/// every view over that writer, a new one for a writer not seen (or whose
/// last view is gone).
pub(crate) fn wal_tick(key: usize) -> std::sync::Arc<AtomicU64> {
    let mut guard = TICKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some(t) = map.get(&key).and_then(std::sync::Weak::upgrade) {
        return t;
    }
    map.retain(|_, w| w.strong_count() > 0);
    let t = std::sync::Arc::new(AtomicU64::new(0));
    map.insert(key, std::sync::Arc::downgrade(&t));
    t
}
/// How long a truncation waits for readers (ms): not the writer's
/// 30 s busy timeout, which would hold the writer's mutex that long behind
/// one slow reader.
const WAIT_MS: u32 = 500;
/// The writer's busy timeout (ms), restored after the truncation (both
/// pragma blocks in `sqlite.rs` set 30000).
const WRITER_BUSY_MS: u32 = 30_000;

/// The -wal size (bytes) above which the store truncates it: 128 MiB, twice
/// the 64 MiB `journal_size_limit` the writer sets. Normal traffic never
/// reaches it (an autocheckpoint resets the log near 4 MiB), so passing it
/// means the log is not being reset and a truncation is owed.
pub const WAL_CEILING_BYTES: u64 = 128 * 1024 * 1024;
/// Environment override for [`WAL_CEILING_BYTES`], in bytes. Read once per
/// process; a value that does not parse as a non-zero `u64` is ignored.
pub const WAL_CEILING_ENV: &str = "CIRIS_PERSIST_SQLITE_WAL_CEILING_BYTES";
/// The door reads the -wal's size on every this-many-th write.
pub const WAL_CHECK_EVERY: u64 = 64;
/// A blocked WAL truncation is retried from the door at most this often.
pub const WAL_RETRY_SECS: u64 = 5;

const ERASURE: u8 = 1;
const WAL: u8 = 2;

struct Debt {
    kinds: u8,
    /// When the WAL truncation was last tried (a blocked one).
    wal_tried: Option<Instant>,
}

/// The -wal ceiling in force: [`WAL_CEILING_ENV`] or [`WAL_CEILING_BYTES`].
#[must_use]
pub fn wal_ceiling_bytes() -> u64 {
    static CEILING: OnceLock<u64> = OnceLock::new();
    *CEILING.get_or_init(|| {
        std::env::var(WAL_CEILING_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(WAL_CEILING_BYTES)
    })
}

fn with_map<R>(f: impl FnOnce(&mut HashMap<usize, Debt>) -> R) -> R {
    let mut g = OWED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let map = g.get_or_insert_with(HashMap::new);
    let r = f(map);
    ANY.store(!map.is_empty(), Ordering::Release);
    r
}

/// Add `kind` to the store's debt. `true` when the store did not already owe
/// that kind (the first block of an episode).
fn add(key: usize, kind: u8, tried: bool) -> bool {
    with_map(|m| {
        let d = m.entry(key).or_insert(Debt {
            kinds: 0,
            wal_tried: None,
        });
        let fresh = d.kinds & kind == 0;
        d.kinds |= kind;
        if tried {
            d.wal_tried = Some(monotonic_now());
        }
        fresh
    })
}

/// The store `key` owes a truncation (an erasure write is about to run).
pub(crate) fn owe(key: usize) {
    add(key, ERASURE, false);
}

/// [`owe`] for the store whose writer is `conn`: a delete made on the shared
/// handle, past the write door, whose bytes would otherwise stay in the -wal
/// until something else reset it. The door truncates after its next write.
pub(crate) fn owe_for(conn: &std::sync::Arc<parking_lot::Mutex<Connection>>) {
    owe(std::sync::Arc::as_ptr(conn) as usize);
}

/// [`owe_for`], and truncate at once on the writer the caller has locked
/// (`guard`), after its delete has committed. Blocked by a reader it stays
/// owed.
pub(crate) fn erased_now(
    conn: &std::sync::Arc<parking_lot::Mutex<Connection>>,
    guard: &Connection,
) {
    let key = std::sync::Arc::as_ptr(conn) as usize;
    owe(key);
    let _ = checkpoint(key, guard, true, false);
}

/// Whether the store `key` owes an **erasure** truncation.
pub(crate) fn owed(key: usize) -> bool {
    ANY.load(Ordering::Acquire)
        && OWED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|m| m.get(&key).is_some_and(|d| d.kinds & ERASURE != 0))
}

/// What a truncation came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Truncation {
    /// The log was reset to zero bytes.
    Truncated,
    /// A reader's snapshot kept a frame; the debt is on record.
    Blocked,
    /// The checkpoint errored; the debt is on record.
    Failed,
    /// The disk is full (`SQLITE_FULL`): reported, never a panic; the
    /// database is intact and the debt is on record.
    Full,
}

impl Truncation {
    /// The word the maintenance report carries.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Truncation::Truncated => "truncated",
            Truncation::Blocked => "blocked",
            Truncation::Failed => "failed",
            Truncation::Full => "full",
        }
    }
}

/// `PRAGMA wal_checkpoint(TRUNCATE)` on the writer `conn` of store `key`,
/// which the caller (the write door, or `maintain`) holds. A clean truncation
/// clears both debts; `busy = 1` (a reader's snapshot kept a frame) or an
/// error leaves the debt this call was run for (`erasure`, `wal`) on record.
/// The erasure's blocked/failed warnings are per attempt, as they were; the
/// WAL's is one line per episode (the first block), and one line when it ends.
pub(crate) fn checkpoint(key: usize, conn: &Connection, erasure: bool, wal: bool) -> Truncation {
    // `PRAGMA busy_timeout`, not rusqlite's `Connection::busy_timeout`: the
    // latter links `sqlite3_set_clientdata` (SQLite 3.44), which the Apple
    // system SQLite the darwin and iOS builds link does not export.
    let _ = conn.execute_batch(&format!("PRAGMA busy_timeout = {WAIT_MS};"));
    let r = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    });
    let _ = conn.execute_batch(&format!("PRAGMA busy_timeout = {WRITER_BUSY_MS};"));
    match r {
        Ok(0) => {
            let had_wal = with_map(|m| m.remove(&key)).is_some_and(|d| d.kinds & WAL != 0);
            if had_wal {
                tracing::info!(
                    "wal bound: the blocked WAL truncation completed; the -wal is reset (CIRISPersist#1319)"
                );
            }
            Truncation::Truncated
        }
        Ok(_) => {
            if erasure {
                tracing::warn!(
                    "erasure floor: a reader blocked the WAL truncation; retried after the next write"
                );
                add(key, ERASURE, false);
            }
            if wal && add(key, WAL, true) {
                tracing::warn!(
                    wal_bytes = wal_file_bytes(conn),
                    "wal bound: a reader blocked the WAL truncation; retried from the write \
                     door every {WAL_RETRY_SECS} s and reported by maintain (CIRISPersist#1319)"
                );
            }
            Truncation::Blocked
        }
        Err(e) => {
            if erasure {
                tracing::warn!(
                    "erasure floor: WAL truncation failed ({e}); retried after the next write"
                );
                add(key, ERASURE, false);
            }
            if wal && add(key, WAL, true) {
                tracing::warn!(
                    "wal bound: WAL truncation failed ({e}); retried from the write door (CIRISPersist#1319)"
                );
            }
            if matches!(
                &e,
                rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull
            ) {
                Truncation::Full
            } else {
                Truncation::Failed
            }
        }
    }
}

/// The write door's after-commit step: pay an erasure debt, and truncate a
/// -wal that has passed the ceiling or whose blocked truncation is due a
/// retry. The common write costs one atomic load and one relaxed increment.
pub(crate) fn after_write(key: usize, conn: &Connection, tick: &AtomicU64) {
    let erasure = owed(key);
    let wal = wal_due(key, conn, tick);
    if erasure || wal {
        let _ = checkpoint(key, conn, erasure, wal);
    }
}

fn wal_due(key: usize, conn: &Connection, tick: &AtomicU64) -> bool {
    if ANY.load(Ordering::Acquire) {
        let state = OWED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|m| m.get(&key).map(|d| (d.kinds & WAL != 0, d.wal_tried)));
        if let Some((true, tried)) = state {
            return tried.is_none_or(|t| t.elapsed().as_secs() >= WAL_RETRY_SECS);
        }
    }
    size_read_due(tick) && wal_file_bytes(conn) > wal_ceiling_bytes()
}

/// Whether this write of the store is one that reads the -wal's size: every
/// [`WAL_CHECK_EVERY`]-th by the store's own count.
fn size_read_due(tick: &AtomicU64) -> bool {
    tick.fetch_add(1, Ordering::Relaxed)
        .is_multiple_of(WAL_CHECK_EVERY)
}

/// The path of the main database file, or `None` for an in-memory or
/// temporary database.
pub(crate) fn main_file(conn: &Connection) -> Option<std::path::PathBuf> {
    let p = conn.path()?;
    if p.is_empty() || p == ":memory:" || p.starts_with("file::memory:") {
        return None;
    }
    Some(std::path::PathBuf::from(p))
}

pub(crate) fn sibling(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

/// Size of a file, `0` when it does not exist or cannot be read.
pub(crate) fn file_bytes(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// The -wal's size in bytes: `0` for an in-memory database or no -wal.
pub(crate) fn wal_file_bytes(conn: &Connection) -> u64 {
    main_file(conn).map_or(0, |p| file_bytes(&sibling(&p, "-wal")))
}

/// A store in a folder of its own, to look for deleted text in its files.
#[cfg(test)]
pub(crate) struct OnDisk {
    pub(crate) store: super::sqlite::SqliteBackend,
    dir: tempfile::TempDir,
}

#[cfg(test)]
impl OnDisk {
    pub(crate) async fn new() -> Self {
        use super::Backend as _;
        let dir = tempfile::tempdir().unwrap();
        let store =
            super::sqlite::SqliteBackend::open(dir.path().join("store.db").to_str().unwrap())
                .await
                .unwrap();
        store.run_migrations().await.unwrap();
        Self { store, dir }
    }

    /// Whether `text` stands in any file of the store.
    pub(crate) fn has(&self, text: &str) -> bool {
        std::fs::read_dir(self.dir.path()).unwrap().any(|f| {
            let bytes = std::fs::read(f.unwrap().path()).unwrap();
            bytes.windows(text.len()).any(|w| w == text.as_bytes())
        })
    }

    /// The next write of any kind at the write door.
    pub(crate) async fn next_write(&self) {
        self.store
            .write(|c| c.execute_batch("CREATE TABLE IF NOT EXISTS t (x)"))
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use crate::store::sqlite::SqliteBackend;

    /// Two stores whose writes strictly alternate: each store's -wal size is
    /// read on every 64th write of ITS OWN. Under one shared count the second
    /// store would land on the odd counts every time and never be read.
    #[test]
    fn each_store_counts_its_own_writes_toward_the_wal_size_read() {
        use super::{size_read_due, wal_tick, WAL_CHECK_EVERY};
        let (a, b) = (wal_tick(usize::MAX - 1), wal_tick(usize::MAX - 2));
        let (mut read_a, mut read_b) = (0u64, 0u64);
        for _ in 0..(WAL_CHECK_EVERY * 4) {
            read_a += u64::from(size_read_due(&a));
            read_b += u64::from(size_read_due(&b));
        }
        assert_eq!(
            (read_a, read_b),
            (4, 4),
            "each store is read once per WAL_CHECK_EVERY of its own writes"
        );
        // Every view over one writer shares that writer's count; another
        // writer has its own.
        assert!(std::sync::Arc::ptr_eq(&a, &wal_tick(usize::MAX - 1)));
        assert!(!std::sync::Arc::ptr_eq(&a, &b));
        // A writer whose last view is gone starts a new count.
        drop(b);
        let again = wal_tick(usize::MAX - 2);
        assert_eq!(again.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    /// v62.0.5 — **no production line calls a rusqlite API that links
    /// `sqlite3_set_clientdata`** (SQLite 3.44): `busy_timeout`,
    /// `busy_handler`, `trace_v2`. The darwin and iOS builds link Apple's
    /// system SQLite, which does not export it, so the call fails at link time
    /// there and nowhere else (the 62.0.5 CI red). Comment lines and test
    /// modules are skipped.
    #[test]
    fn no_production_line_links_sqlite3_set_clientdata() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let mut files = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(files.len() > 50, "the scan reads the tree");
        let mut hits = Vec::new();
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            for (i, line) in text.lines().enumerate() {
                let t = line.trim_start();
                if t.starts_with("#[cfg(test)]") {
                    break;
                }
                if t.starts_with("//") {
                    continue;
                }
                for api in [".busy_timeout(", ".busy_handler(", ".trace_v2("] {
                    if t.contains(api) {
                        hits.push(format!("{}:{}: {api}", f.display(), i + 1));
                    }
                }
            }
        }
        assert_eq!(hits, Vec::<String>::new(), "use the PRAGMA, not the API");
    }

    fn on_disk(dir: &std::path::Path, mark: &[u8]) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                std::fs::read(e.path()).is_ok_and(|b| b.windows(mark.len()).any(|w| w == mark))
            })
            .map(|e| e.path().display().to_string())
            .collect()
    }

    /// v62.0.5 — **a truncation a reader blocks is owed, not passed.** An
    /// erasure under a reader's snapshot leaves the mark set and the bytes in
    /// the -wal; once the reader ends, the next ordinary write truncates,
    /// clears the mark, and no file holds the bytes.
    #[tokio::test]
    async fn a_truncation_a_reader_blocks_is_owed_then_paid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floor.db");
        let b = SqliteBackend::open(path.to_string_lossy().to_string())
            .await
            .unwrap();
        let mark = b"ERASURE-FLOOR-UNIT-MARK";
        b.write(|c| {
            c.execute_batch("CREATE TABLE t(x TEXT);")?;
            c.execute("INSERT INTO t VALUES (?1)", [&mark[..]])
        })
        .await
        .unwrap();
        assert!(!on_disk(dir.path(), mark).is_empty(), "the scan is live");

        let reader = rusqlite::Connection::open(&path).unwrap();
        let snapshot = reader.unchecked_transaction().unwrap();
        let n: i64 = snapshot
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        b.write_erasing(|c| c.execute("DELETE FROM t", []))
            .await
            .unwrap();
        assert!(
            b.erasure_floor_pending(),
            "a reader's snapshot blocked the truncation: it is owed"
        );
        drop(snapshot);
        drop(reader);

        b.write(|c| c.execute("CREATE TABLE u(y INTEGER)", []))
            .await
            .unwrap();
        assert!(!b.erasure_floor_pending(), "the next write paid it");
        assert_eq!(
            on_disk(dir.path(), mark),
            Vec::<String>::new(),
            "no file under the store holds the erased bytes"
        );
    }
}
