//! **What a store of SQLite needs to be opened and brought to its last form**: the settings of a connection, the migrations with what the program does between them, and the two forms
//! in which a time was written. The move of such a store uses it (`store::moving`), and SQLite's own backend as long as there is one.
use rusqlite::{Connection, OptionalExtension as _};

/// #848 — parse an instant this backend stores as TEXT: RFC 3339 (what every
/// writer in this crate stamps) or the bare `YYYY-MM-DD HH:MM:SS[.SSS]` a
/// column DEFAULT produced (V145's `minted_at` backfill copies `created_at`,
/// which was defaulted). Both are UTC. `None` if neither shape parses.
pub(crate) fn parse_sqlite_instant(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&chrono::Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

/// The settings that every writer had.
pub(crate) fn with_settings(conn: Connection) -> Result<Connection, rusqlite::Error> {
    // Foreign keys are off by default in SQLite for backwards
    // compat — turn them on so any future FK constraints we
    // declare actually fire. None today, but good hygiene.
    //
    // v0.8.4: `busy_timeout = 30000` (ms) matches the
    // CIRISAgent iOS connection-open default. Per the
    // hard-won-victory lesson in
    // `ciris_engine/logic/persistence/db/core.py` —
    // contended SQLite operations should wait up to 30s
    // for the lock rather than fail-fast with SQLITE_BUSY.
    // Applies universally (not iOS-specific) — good
    // hygiene on Pi-class deployments + dev laptops with
    // background indexers touching the WAL.
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;\n\
                 PRAGMA journal_mode = WAL;\n\
                 PRAGMA synchronous = NORMAL;\n\
                 PRAGMA busy_timeout = 30000;\n\
                 PRAGMA wal_autocheckpoint = 1000;\n\
                 PRAGMA journal_size_limit = 67108864;\n\
                 PRAGMA secure_delete = ON;",
        // v62.0.5 — **the erasure floor.** `secure_delete` zeroes a
        // deleted cell and a freed page in the page itself, so an
        // erased row's bytes do not linger in the main file's free
        // space after a checkpoint. It does not reach the -wal: the
        // old page images stay there until the WAL is truncated,
        // which is `erasure_checkpoint`'s job after an erasure
        // commits (Server's erasure_floor_v62 witness).
        // v38.4.0 (CIRISPersist#768) — **the WAL bound, which was
        // ours by omission.** We set `journal_mode = WAL` here and
        // never set a checkpoint threshold or issued one, so the
        // -wal file grew unbounded next to the store: 218 MB
        // against a 1.26 GB database on one production node, 280 MB
        // against 388 MB on another — 72% of that node's footprint
        // in a file nobody was accounting for. No consumer could
        // reasonably fix this: persist opens the database and owns
        // its pragmas, so a checkpoint policy is not something a
        // caller can be expected to know it must supply.
        //
        // **`wal_autocheckpoint` alone does NOT bound the file, and
        // saying so was wrong** (PR #769 review; probed rather than
        // argued). SQLite's default autocheckpoint is ALREADY 1000
        // pages — the 218 MB WAL grew with that setting active — and
        // a passive checkpoint RECYCLES the WAL's pages rather than
        // shrinking the file, so an already-expanded `-wal` stays
        // expanded. It is kept here as an explicit statement of the
        // threshold, not as the bound.
        //
        // `journal_size_limit` is the bound: it truncates the WAL
        // back down after each checkpoint instead of leaving it at
        // its high-water mark. The default is -1 — UNLIMITED, which
        // is precisely how a `-wal` reaches 72% of a store's
        // footprint. 64 MiB is a working ceiling well above normal
        // transaction volume and far below the observed 218/280 MB.
        //
        // Neither pragma can force a checkpoint past a long-running
        // reader; a reader that never yields still defers one. That
        // is a liveness property of the reader, not something a
        // pragma can fix, and it is stated here so the next person
        // does not read this block as a guarantee it is not.
    )?;
    // #784 — the key digest in SQL (queries only; see `key_digest`).
    crate::federation::key_digest::register_sqlite_fn(&conn)?;
    Ok(conn)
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

/// CIRISPersist#1238 — **the one way a SQLite write transaction begins:
/// `BEGIN IMMEDIATE`.**
///
/// rusqlite's `Connection::transaction()` is `BEGIN DEFERRED`: the
/// transaction takes no lock until its first statement, and a read-then-write
/// body (`store_planned_key_record` reads `sqlite_next_key_serve_position`,
/// then INSERTs) holds a SHARED read snapshot when it reaches the write.
/// SQLite does not run the busy handler for that read-to-write upgrade (a
/// waiting reader could deadlock the writer it waits on), so when another
/// PROCESS on the same file holds the write lock the upgrade fails
/// `SQLITE_BUSY` at once and `busy_timeout = 30000` never applies. Edge saw
/// every multi-process writer on one file fail in 1–3 ms.
///
/// `BEGIN IMMEDIATE` takes the write lock at `BEGIN`, before any read, and a
/// `BEGIN` that finds the lock held DOES run the busy handler: the second
/// writer waits up to the busy timeout instead of failing.
///
/// Read-only transactions stay deferred (`unchecked_transaction` on the read
/// door, where the connection is `SQLITE_OPEN_READ_ONLY`). The from-disk gate
/// `every_sqlite_write_transaction_is_immediate_1238` refuses a bare
/// `.transaction()` anywhere a rusqlite connection is in scope, and names
/// each deferred read-only site with its reason.
pub fn write_tx(conn: &mut Connection) -> rusqlite::Result<rusqlite::Transaction<'_>> {
    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
}

/// The migration whose one statement marks every row without an address
/// ([`crate::federation::edition2::index_reads::fill_addresses_sqlite`]).
const V_MARKS_UNADDRESSED: i32 = 316;

/// v63.4.1 -- run the migrations with the row work of V316 done before it, in
/// small transactions. A process killed at any point goes on from there at the
/// next open: each migration and each batch commits by itself.
pub(crate) fn migrate_in_pieces(
    conn: &mut Connection,
) -> Result<Vec<i32>, crate::store::migration_runner::MigrationError> {
    use crate::store::migration_runner::{run_sqlite, sqlite_migrations, MigrationError};
    let all = sqlite_migrations();
    let now = &crate::host::clock::now;
    let mut versions = Vec::new();
    let step = |e: crate::federation::Error| MigrationError::Apply {
        version: V_MARKS_UNADDRESSED,
        name: "before local_blob_received".to_owned(),
        detail: e.to_string(),
        sqlstate: None,
    };
    if !is_applied(conn, V_MARKS_UNADDRESSED)? {
        versions = run_sqlite(conn, &all, Some(V_MARKS_UNADDRESSED - 1), now)?.versions();
        crate::federation::edition2::index_reads::backfill_sqlite(conn).map_err(step)?;
        crate::federation::edition2::index_reads::fill_addresses_sqlite(conn, None)
            .map_err(step)?;
    }
    versions.extend(run_sqlite(conn, &all, None, now)?.versions());
    Ok(versions)
}

/// Whether migration `version` is in the store's history.
fn is_applied(
    conn: &Connection,
    version: i32,
) -> Result<bool, crate::store::migration_runner::MigrationError> {
    let hist =
        |e: rusqlite::Error| crate::store::migration_runner::MigrationError::History(e.to_string());
    let table: bool = conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'refinery_schema_history')",
            [],
            |r| r.get(0),
        )
        .map_err(hist)?;
    if !table {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM refinery_schema_history WHERE version = ?1)",
        [version],
        |r| r.get(0),
    )
    .map_err(hist)
}

/// Bring a store of an earlier release to V320, with what its open adds to the rows that were there before. For the move of it
/// (`store::moving`): what only the columns and the indexes of SQLite's store need is left out.
#[cfg(feature = "ceg")]
pub(crate) fn bring_up(conn: &mut Connection) -> Result<(), crate::store::Error> {
    use crate::federation::edition2::index_reads;
    crate::store::sqlite_temp::use_a_temporary_directory(conn);
    let failed = |what: &str, e: &dyn std::fmt::Display| crate::store::Error::Migration {
        sqlstate: None,
        detail: format!("{what}: {e}"),
    };
    migrate_in_pieces(conn).map_err(|e| failed("sqlite migrations", &e))?;
    index_reads::backfill_sqlite(conn).map_err(|e| failed("V309 scan-column backfill", &e))?;
    index_reads::fill_room_rows_sqlite(conn).map_err(|e| failed("V318 room-row fill", &e))?;
    Ok(())
}
