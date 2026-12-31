//! The SQLite store that is moved, held by this process alone.
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ceg_store::types::Id;
use parking_lot::{Mutex, MutexGuard};
use rusqlite::types::Value;
use rusqlite::{Connection, ErrorCode, OpenFlags};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::facts::{Fact, Given, NotRead, Piece, Table};
use super::look::{beside, count, itself, Look, Uses, MARK};
use super::over::{point, tables, Broken, Refused, STATEMENTS};
use super::tables::{Class, Holds, TABLES};
use crate::federation::at_rest_cascade::resolve_persisted_content_master;
use crate::store::ceg::copy::Moved;
use crate::store::sqlite::SqliteBackend;

const HISTORY: &str = "refinery_schema_history";
/// The line behind the mark that says that the file was emptied to its end.
const EMPTIED: i32 = MARK + 1;

/// Statements, and the bytes of blobs: a few of them can be more than the write-ahead file is to hold.
fn has_long_lines(table: &str) -> bool {
    table == STATEMENTS || tables().any(|t| t.name == table && t.piece.is_some())
}

/// So many lines are deleted at once while the file is emptied, so that the write-ahead file stays small.
const LINES: i64 = 500;
/// The head of a write-ahead file.
const WAL_HEAD: u64 = 32;
/// So many bytes of zeros are written at once over free pages.
const ZEROS: i64 = 1 << 18;
/// With so many bytes left in it the file is still made shorter: SQLite builds all of them anew in memory, and writes them into the write-ahead file.
const LITTLE: i64 = 16 << 20;

type Sql<T> = rusqlite::Result<T>;

pub(super) struct Old {
    /// Behind a lock, so that it can be lent to a backend that asks it ([`Self::as_a_backend`]). No piece of work here holds it while it calls another.
    c: Arc<Mutex<Connection>>,
    /// As it was given: the folder of the new store is beside this.
    path: PathBuf,
    /// The file, if that is a link.
    file: PathBuf,
}

/// Is this table not moved?
fn stays(class: Class) -> bool {
    matches!(class, Class::Host(_) | Class::Own | Class::Earlier { .. })
}

/// What a statement is known by, without its bytes.
pub(super) struct Known {
    pub(super) statement: Id,
    pub(super) row: Id,
    pub(super) first_held: i64,
    pub(super) place: i64,
}

/// What a line of a table becomes: its facts, and the bytes that it carries.
pub(super) type Becomes = (Vec<Fact>, Option<Piece>);

/// Why a line does not become anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NotMoved {
    /// A column does not read.
    Column(NotRead),
    /// Its bytes are not those of its hash.
    Bytes,
}

/// Write zeros over this file, the first `head` bytes before the others. Each is synced. How long it is, if it is there.
fn with_zeros(path: &Path, head: u64) -> Result<Option<u64>, Refused> {
    let zeros = || -> std::io::Result<Option<u64>> {
        let mut file = match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        for part in [head.min(len), len.saturating_sub(head)] {
            if part > 0 {
                std::io::copy(&mut std::io::repeat(0).take(part), &mut file)?;
                file.sync_all()?;
            }
        }
        Ok(Some(len))
    };
    Ok(zeros().map_err(ceg_store::Error::from)?)
}

impl Old {
    /// Take the file, which has to be there. Nobody else can read or write it until this goes. It writes nothing.
    pub(super) fn take(path: &Path) -> Result<Self, Refused> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let c = Connection::open_with_flags(path, flags)?;
        let hold = || {
            // the lock comes with the first use, and stays: `locking_mode` before anything is read
            c.execute_batch(
                "PRAGMA locking_mode = EXCLUSIVE; PRAGMA busy_timeout = 2000; PRAGMA temp_store = MEMORY; \
                 PRAGMA synchronous = FULL; PRAGMA secure_delete = ON; PRAGMA foreign_keys = OFF; \
                 BEGIN IMMEDIATE; COMMIT;",
            )
        };
        hold().map_err(|e| match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Refused::InUse,
            _ => e.into(),
        })?;
        // some of a backend's reads need it
        crate::federation::key_digest::register_sqlite_fn(&c)?;
        Ok(Self {
            c: Arc::new(Mutex::new(c)),
            path: path.to_owned(),
            file: itself(path),
        })
    }

    fn c(&self) -> MutexGuard<'_, Connection> {
        self.c.lock()
    }

    /// Something that is asked of the connection itself.
    pub(super) fn with<T>(&self, ask: impl FnOnce(&Connection) -> Sql<T>) -> Sql<T> {
        ask(&self.c())
    }

    /// The old store as Persist reads it, on this connection, for nobody else gets in. It has no settings of a host.
    pub(super) fn as_a_backend(&self) -> SqliteBackend {
        SqliteBackend::from_conn_handle(self.c.clone())
    }

    #[cfg(feature = "cirisgraph")]
    pub(super) fn as_a_graph(&self) -> crate::graph::sqlite::SqliteGraphBackend {
        crate::graph::sqlite::SqliteGraphBackend::new(self.c.clone())
    }

    fn has_line(&self, version: i32) -> Sql<bool> {
        let sql = format!("SELECT EXISTS (SELECT 1 FROM {HISTORY} WHERE version = ?1)");
        self.c().query_row(&sql, [version], |r| r.get(0))
    }

    /// Has it the mark that says "moved"?
    pub(super) fn is_marked(&self) -> Sql<bool> {
        self.has_line(MARK)
    }

    pub(super) fn is_emptied(&self) -> Sql<bool> {
        self.has_line(EMPTIED)
    }

    /// What SQLite says of its own file: "ok", or the first thing that is wrong.
    pub(super) fn says_of_its_file(&self) -> Sql<String> {
        self.c()
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
    }

    fn line(&self, version: i32, name: &str) -> Sql<usize> {
        self.c().execute(
            &format!("INSERT INTO {HISTORY} (version, name, applied_on, checksum) VALUES (?1, ?2, ?3, '0')"),
            rusqlite::params![version, name, crate::host::clock::now().to_rfc3339()],
        )
    }

    /// **The moment of the change.** It is safe when the line is written: an error behind it says that the change was made.
    pub(super) fn mark(&self) -> Result<(), Refused> {
        self.line(MARK, "moved_to_the_ceg_store")?;
        self.cut_wal()
            .map_err(|e| Refused::AfterTheChange(Box::new(e)))
    }

    /// Bring what is in the write-ahead file into the database, **write zeros over it**, and cut it to nothing. SQLite only cuts it, and then what was in it
    /// stays on the disk where nobody sees it.
    fn cut_wal(&self) -> Result<(), Refused> {
        let checkpoint = |kind: &str| -> Result<(), Refused> {
            let sql = format!("PRAGMA wal_checkpoint({kind})");
            let busy: i64 = self.c().query_row(&sql, [], |r| r.get(0))?;
            // nobody else has the file
            if busy == 0 {
                Ok(())
            } else {
                Err(Refused::InUse)
            }
        };
        // all of it is in the database now, and synced, so nothing in the file is needed any more
        checkpoint("RESTART")?;
        // The head first, and for good. Without a head the file counts as empty; with one, a file that is zeros from the middle on would bring back
        // the older pages of its beginning.
        if with_zeros(&beside(&self.file, "-wal"), WAL_HEAD)? > Some(0) {
            point("the write-ahead file is zeros");
        }
        checkpoint("TRUNCATE")
    }

    /// Take away what stands beside the file: the write-ahead file, and the `-shm` file that a reader left. **That can hold a piece of the memory of the
    /// process that read**: where the first frame of the write-ahead file is not whole after a power cut, SQLite copies a block into it that it never cleared
    /// (`walIndexRecover`). Nobody uses it now, for the index of this connection is in memory and no other gets in.
    pub(super) fn wipe_beside(&self) -> Result<(), Refused> {
        self.cut_wal()?;
        let shm = beside(&self.file, "-shm");
        if with_zeros(&shm, 0)?.is_some() {
            std::fs::remove_file(shm).map_err(ceg_store::Error::from)?;
        }
        Ok(())
    }

    /// Every held statement in order of arrival. The sort is over these few bytes and in memory.
    pub(super) fn statements(&self) -> Sql<Vec<Known>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT statement_id, row_id, first_held_us, admitted_us FROM ceg_statements ORDER BY first_held_us, statement_id",
        )?;
        let all = st.query_map([], |r| {
            Ok(Known {
                statement: r.get(0)?,
                row: r.get(1)?,
                first_held: r.get(2)?,
                place: r.get(3)?,
            })
        })?;
        all.collect()
    }

    pub(super) fn with_bytes(&self, k: &Known) -> Sql<Moved> {
        let c = self.c();
        let mut st =
            c.prepare_cached("SELECT bytes FROM ceg_statements WHERE statement_id = ?1")?;
        Ok(Moved {
            statement: k.statement,
            row: k.row,
            first_held: k.first_held,
            place: k.place,
            bytes: st.query_row([&k.statement[..]], |r| r.get(0))?,
        })
    }

    /// Each line of this table in its order: the name by which the host is told of it, and what becomes of it.
    pub(super) fn lines(
        &self,
        table: &Table,
        given: &Given,
        each: &mut dyn FnMut(String, Result<Becomes, NotMoved>) -> Result<(), Refused>,
    ) -> Result<(), Refused> {
        let c = self.c();
        let mut st = c.prepare(table.select)?;
        let mut lines = st.query([])?;
        while let Some(line) = lines.next()? {
            let becomes = || {
                let facts = (table.facts)(line, given).map_err(NotMoved::Column)?;
                let piece = table.piece.map_or(Ok(None), |of| of(line));
                let piece = piece.map_err(NotMoved::Column)?;
                // the new store keeps bytes under the hash that it is told, and does not look
                let whole = |p: &Piece| Sha256::digest(&p.bytes)[..] == p.hash;
                if piece.as_ref().is_none_or(whole) {
                    Ok((facts, piece))
                } else {
                    Err(NotMoved::Bytes)
                }
            };
            each(table.name_of(line)?, becomes())?;
        }
        Ok(())
    }

    /// **Show the old store as the new one has it, until [`Self::as_it_is`]**: without the damaged rows that the host goes on without, and without names of rows that
    /// are not held, which the new store cannot have. So both can be asked the same.
    ///
    /// It is a transaction that is taken back: nothing of it comes into the file or beside it, and nothing can be written meanwhile.
    pub(super) fn show_as_moved(&self, without: &[Broken]) -> Result<(), Refused> {
        self.c()
            .execute_batch("PRAGMA cache_spill = OFF; BEGIN IMMEDIATE")?;
        for table in tables().filter(|t| !t.key.is_empty()) {
            let named: Vec<&str> = without
                .iter()
                .filter(|b| b.table == table.name)
                .map(|b| &*b.key)
                .collect();
            if !named.is_empty() {
                self.take_out(table, &named)?;
            }
        }
        for b in without.iter().filter(|b| b.table == STATEMENTS) {
            let id = hex::decode(&b.key).unwrap_or_default();
            let gone = "DELETE FROM ceg_statements WHERE statement_id = ?1";
            self.c().execute(gone, [id])?;
        }
        self.c().execute_batch(
            "DELETE FROM ceg_row_names WHERE row_id NOT IN (SELECT row_id FROM ceg_statements); \
             DELETE FROM ceg_room_rows WHERE statement_id NOT IN (SELECT statement_id FROM ceg_statements); \
             DELETE FROM hard_case_events WHERE attestation_id NOT IN (SELECT attestation_id FROM federation_attestations); \
             PRAGMA query_only = ON",
        )?;
        Ok(())
    }

    /// Delete the lines of this table that have one of these names, by their primary key.
    fn take_out(&self, table: &Table, named: &[&str]) -> Result<(), Refused> {
        let c = self.c();
        let mut key = c.prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0")?;
        let key: Vec<String> = key
            .query_map([table.name], |r| r.get(0))?
            .collect::<Sql<_>>()?;
        let mut gone: Vec<Vec<Value>> = vec![];
        let mut st = c.prepare(table.select)?;
        let mut lines = st.query([])?;
        while let Some(line) = lines.next()? {
            if named.contains(&&*table.name_of(line)?) {
                let of = key.iter().map(|column| line.get(&**column));
                gone.push(of.collect::<Sql<_>>()?);
            }
        }
        let is_it: Vec<String> = key.iter().map(|k| format!("{k} IS ?")).collect();
        let sql = format!("DELETE FROM {} WHERE {}", table.name, is_it.join(" AND "));
        for line in gone {
            c.execute(&sql, rusqlite::params_from_iter(line))?;
        }
        Ok(())
    }

    /// The end of [`Self::show_as_moved`], also of one that failed.
    pub(super) fn as_it_is(&self) -> Sql<()> {
        let c = self.c();
        c.execute_batch("PRAGMA query_only = OFF")?;
        if !c.is_autocommit() {
            c.execute_batch("ROLLBACK")?;
        }
        c.execute_batch("PRAGMA cache_spill = ON")
    }

    /// This device's content master, by its row. `Ok(None)`: it never had one. An error says why it cannot be had now. **None is made here.**
    pub(super) fn master(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        let row = self.c().query_row(
            "SELECT key_kind, master_key_b64 FROM federation_content_master",
            [],
            |r| {
                let key: Option<String> = r.get(1)?;
                Ok((r.get::<_, String>(0)?, key.map(Zeroizing::new)))
            },
        );
        let (kind, key) = match row {
            Ok(row) => row,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            // without what stands in the row
            Err(_) => return Err("its row does not read".into()),
        };
        let key = resolve_persisted_content_master(&kind, key.as_ref().map(|k| k.as_str()));
        key.map(|k| Some(Zeroizing::new(k)))
            .map_err(|e| e.to_string())
    }

    /// Take what was moved out of the file, and every trace of it out of its pages. Each step is a commit of its own, so this goes on where it
    /// was stopped. `step` is called between two of them.
    pub(super) fn empty(&self, uses: &Uses, step: &mut dyn FnMut()) -> Result<(), Refused> {
        let names = |sql: &str| -> Sql<Vec<String>> {
            let c = self.c();
            let mut st = c.prepare(sql)?;
            let all = st.query_map([], |r| r.get(0))?.collect();
            all
        };
        // Tables with nothing or little in them go in one commit: with their indexes they are most of the file's pages, and one by one they would be hundreds of
        // steps, each with its syncs. The others go in steps that keep the write-ahead file small
        let (mut empty, mut filled) = (String::new(), vec![]);
        for (table, class) in TABLES {
            if !self.has_table(table)? {
                continue;
            }
            let one = format!("SELECT EXISTS (SELECT 1 FROM {table})");
            if !self.c().query_row(&one, [], |r| r.get::<_, bool>(0))? {
                empty += &format!("DROP TABLE {table};");
            } else if !stays(class) || uses.deletes(class) {
                let some = format!("SELECT count(*) FROM (SELECT 1 FROM {table} LIMIT ?1)");
                let lines: i64 = self.c().query_row(&some, [LINES + 1], |r| r.get(0))?;
                if lines <= LINES && !has_long_lines(table) {
                    empty += &format!("DROP TABLE {table};");
                } else {
                    filled.push(table);
                }
            }
        }
        if !empty.is_empty() {
            self.c().execute_batch(&format!("BEGIN; {empty} COMMIT;"))?;
            self.cut_wal()?;
            step();
        }
        for table in filled {
            for kind in ["trigger", "index"] {
                for name in names(&format!(
                    "SELECT name FROM sqlite_master WHERE type = '{kind}' AND tbl_name = '{table}' AND sql IS NOT NULL"
                ))? {
                    self.c().execute_batch(&format!("DROP {kind} \"{name}\""))?;
                    self.cut_wal()?;
                    step();
                }
            }
            // some tables have no rowid; what is held in one step is bounded for all of them
            let key: String = self.c().query_row(
                &format!(
                    "SELECT group_concat(name) FROM pragma_table_info('{table}') WHERE pk > 0"
                ),
                [],
                |r| {
                    Ok(r.get::<_, Option<String>>(0)?
                        .unwrap_or_else(|| "rowid".into()))
                },
            )?;
            let some = format!(
                "DELETE FROM {table} WHERE ({key}) IN (SELECT {key} FROM {table} LIMIT {LINES})"
            );
            while self.c().execute(&some, [])? > 0 {
                self.cut_wal()?;
                step();
            }
            self.c().execute_batch(&format!("DROP TABLE {table}"))?;
            self.cut_wal()?;
            step();
        }
        // Free pages can have text from a time before `secure_delete`. A table of zeros takes them all.
        self.c()
            .execute_batch("CREATE TABLE IF NOT EXISTS moved_zeros (z BLOB)")?;
        let free = || -> Sql<i64> {
            self.c()
                .query_row("PRAGMA freelist_count", [], |r| r.get(0))
        };
        while free()? > 0 {
            self.c()
                .execute("INSERT INTO moved_zeros VALUES (zeroblob(?1))", [ZEROS])?;
            self.cut_wal()?;
            step();
        }
        while self.c().execute(
            "DELETE FROM moved_zeros WHERE rowid IN (SELECT rowid FROM moved_zeros LIMIT 8)",
            [],
        )? > 0
        {
            self.cut_wal()?;
            step();
        }
        self.c().execute_batch("DROP TABLE moved_zeros")?;
        self.cut_wal()?;
        step();
        if !self.is_emptied()? {
            self.line(EMPTIED, "emptied_of_what_was_moved")?;
            self.cut_wal()?;
            step();
        }
        Ok(())
    }

    /// Give the free pages back to the system. They are zeros by now, so nothing waits for this but the room: with more than [`LITTLE`] left in it the file
    /// keeps its length, and what the host goes on writing there takes the free pages first. Whether it is as short as it can be.
    pub(super) fn shrink(&self) -> Result<bool, Refused> {
        let says = |of: &str| -> Sql<i64> {
            self.c()
                .query_row(&format!("PRAGMA {of}"), [], |r| r.get(0))
        };
        let (all, free, size) = (
            says("page_count")?,
            says("freelist_count")?,
            says("page_size")?,
        );
        if free == 0 {
            return Ok(true);
        }
        if (all - free).saturating_mul(size) > LITTLE {
            return Ok(false);
        }
        let done = self.c().execute_batch("VACUUM");
        // also of one that failed: what stays in the file was in it
        self.cut_wal()?;
        done?;
        Ok(true)
    }

    /// The tables that stay, have rows and can hold text, with the count.
    pub(super) fn left(&self) -> Sql<Vec<(&'static str, Class, u64)>> {
        let mut left = vec![];
        for (table, class) in TABLES {
            let no_text = Class::Own == class
                || matches!(
                    class,
                    Class::Earlier {
                        text: Holds::Neither,
                        ..
                    }
                );
            if !stays(class) || no_text || !self.has_table(table)? {
                continue;
            }
            let rows: i64 =
                self.c()
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
            if rows > 0 {
                left.push((table, class, rows.unsigned_abs()));
            }
        }
        Ok(left)
    }

    fn has_table(&self, table: &str) -> Sql<bool> {
        let there =
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)";
        self.c().query_row(there, [table], |r| r.get(0))
    }

    /// Count again, now that nobody else has the file.
    pub(super) fn look(&self, uses: &Uses) -> Result<Look, Refused> {
        Ok(count(&self.c(), &self.path, uses)?)
    }
}
