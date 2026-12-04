//! v62.0.5 — **the SQLite erasure floor's WAL truncation**
//! ([`SqliteBackend::write_erasing`](super::sqlite::SqliteBackend::write_erasing)).
//!
//! `secure_delete = ON` (the writer's pragma block) zeroes a deleted cell and
//! a freed page in the page itself; the old page images stay in the -wal
//! until it is truncated. An erasure write owes the store one
//! `PRAGMA wal_checkpoint(TRUNCATE)`, which the write door runs on the
//! writer once the erasure has committed ([`owe`], [`owed`], [`checkpoint`]).
//! A truncation a reader's snapshot blocks stays owed, and the door retries
//! after the next write.
//!
//! The owed mark is keyed by the writer's handle (its address), not held on
//! a `SqliteBackend`: the views `from_handles` builds share one writer, and
//! any of them may erase or retry.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use rusqlite::Connection;

/// Any store owes a truncation; the fast path of every write reads only this.
static ANY: AtomicBool = AtomicBool::new(false);
static OWED: Mutex<Option<HashSet<usize>>> = Mutex::new(None);
/// How long an erasure's truncation waits for readers (ms): not the writer's
/// 30 s busy timeout, which would hold the writer's mutex that long behind
/// one slow reader.
const WAIT_MS: u32 = 500;
/// The writer's busy timeout (ms), restored after the truncation (both
/// pragma blocks in `sqlite.rs` set 30000).
const WRITER_BUSY_MS: u32 = 30_000;

fn set(key: usize, owed: bool) {
    let mut set = OWED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let set = set.get_or_insert_with(HashSet::new);
    if owed {
        set.insert(key);
    } else {
        set.remove(&key);
    }
    ANY.store(!set.is_empty(), Ordering::Release);
}

/// The store `key` owes a truncation (an erasure write is about to run).
pub(crate) fn owe(key: usize) {
    set(key, true);
}

/// Whether the store `key` owes a truncation.
pub(crate) fn owed(key: usize) -> bool {
    ANY.load(Ordering::Acquire)
        && OWED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|s| s.contains(&key))
}

/// `PRAGMA wal_checkpoint(TRUNCATE)` on the writer `conn` of store `key`,
/// which the caller (the write door) holds. A clean truncation clears the
/// mark; `busy = 1` (a reader's snapshot kept a frame) or an error leaves it
/// owed.
pub(crate) fn checkpoint(key: usize, conn: &Connection) {
    // `PRAGMA busy_timeout`, not rusqlite's `Connection::busy_timeout`: the
    // latter links `sqlite3_set_clientdata` (SQLite 3.44), which the Apple
    // system SQLite the darwin and iOS builds link does not export.
    let _ = conn.execute_batch(&format!("PRAGMA busy_timeout = {WAIT_MS};"));
    let r = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    });
    let _ = conn.execute_batch(&format!("PRAGMA busy_timeout = {WRITER_BUSY_MS};"));
    match r {
        Ok(0) => set(key, false),
        Ok(_) => {
            tracing::warn!(
                "erasure floor: a reader blocked the WAL truncation; retried after the next write"
            );
            set(key, true);
        }
        Err(e) => {
            tracing::warn!(
                "erasure floor: WAL truncation failed ({e}); retried after the next write"
            );
            set(key, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::store::sqlite::SqliteBackend;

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
