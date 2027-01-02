//! The SQLite store that is moved, held by this process alone.
use std::collections::HashSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ceg_store::types::Id;
use parking_lot::{Mutex, MutexGuard};
use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, ErrorCode, OpenFlags};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::facts::{Fact, Given, NotRead, Piece, Table};
use super::look::{beside, count, Look, MARK};
use super::over::{point, tables, Broken, Refused, STATEMENTS};
use super::tables::{KEEP_THEIR_PLACE, TABLES};
use crate::federation::at_rest_cascade::{
    self, resolve_persisted_content_master, ContentMasterSource,
};
use crate::store::ceg::copy::Moved;
use crate::store::sqlite::SqliteBackend;

const HISTORY: &str = "refinery_schema_history";
/// The line behind the mark that says that the file was emptied to its end.
const EMPTIED: i32 = MARK + 1;
/// The line behind the mark that says that something may have gone out of it: from then on it is no whole store any more.
const EMPTYING: i32 = MARK + 2;
/// The line behind the mark that says that the new store was found not whole at a start. From then on no start empties this file.
const KEPT: i32 = MARK + 3;

/// So many lines are deleted at once at the most while the file is emptied, and about so many bytes: each page that goes is written into the write-ahead file as
/// zeros, and that has to stay small. A single line can be longer, as the bytes of a blob are.
const LINES: usize = 500;
const AT_ONCE: u64 = 4 << 20;
/// A table with no more in it goes at once, together with all others like it.
const FEW_BYTES: u64 = 1 << 16;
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
    /// The file itself, and not a link to it.
    file: PathBuf,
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
    /// Take the file, which has to be there; `path` is no link to it. Nobody else can read or write it until this goes. It writes nothing.
    pub(super) fn take(path: &Path) -> Result<Self, Refused> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let c = Connection::open_with_flags(path, flags)?;
        let hold = || {
            // the lock comes with the first use, and stays: `locking_mode` before anything is read
            c.execute_batch(
                // the two `fullfsync`: on Apple's systems a plain sync leaves the bytes in the drive's cache. Elsewhere they say nothing
                "PRAGMA locking_mode = EXCLUSIVE; PRAGMA busy_timeout = 2000; PRAGMA temp_store = MEMORY; \
                 PRAGMA synchronous = FULL; PRAGMA fullfsync = ON; PRAGMA checkpoint_fullfsync = ON; \
                 PRAGMA secure_delete = ON; PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE; COMMIT;",
            )
        };
        hold().map_err(|e| match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Refused::InUse,
            _ => e.into(),
        })?;
        // some of a backend's reads need it
        crate::federation::key_digest::register_sqlite_fn(&c)?;
        super::facts::give_functions(&c)?;
        Ok(Self {
            c: Arc::new(Mutex::new(c)),
            file: path.to_owned(),
        })
    }

    fn c(&self) -> MutexGuard<'_, Connection> {
        self.c.lock()
    }

    pub(super) fn file(&self) -> &Path {
        &self.file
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

    #[cfg(feature = "cirislens_wa_cert")]
    pub(super) fn as_certificates(&self) -> crate::wa_cert::sqlite::SqliteWaCertBackend {
        crate::wa_cert::sqlite::SqliteWaCertBackend::new(self.c.clone())
    }

    #[cfg(feature = "cirislens_service_token_revocation")]
    pub(super) fn as_revoked_tokens(
        &self,
    ) -> crate::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend {
        crate::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend::new(
            self.c.clone(),
        )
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

    /// Whether all is in it still that was in it at the change. From the first step on that takes something out of it that is not so, and then the new store had been found
    /// whole.
    pub(super) fn is_whole(&self) -> Sql<bool> {
        Ok(!self.has_line(EMPTYING)?)
    }

    /// Whether the new store was found not whole at an earlier start.
    pub(super) fn is_kept(&self) -> Sql<bool> {
        self.has_line(KEPT)
    }

    /// **No start empties this file any more.** What the new store has lost of this device's records nobody can name, so it may look whole later, and this file has them still.
    pub(super) fn keep(&self) -> Result<(), Refused> {
        self.line(KEPT, "the_new_store_was_not_whole", 0)?;
        self.cut_wal()
    }

    /// What SQLite says of its own file: "ok", or the first thing that is wrong.
    pub(super) fn says_of_its_file(&self) -> Sql<String> {
        self.c()
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
    }

    /// `number`: an older Persist reads that column as a number, and ends where it is none.
    fn line(&self, version: i32, name: &str, number: u64) -> Sql<usize> {
        self.c().execute(
            &format!("INSERT OR REPLACE INTO {HISTORY} (version, name, applied_on, checksum) VALUES (?1, ?2, ?3, ?4)"),
            rusqlite::params![version, name, crate::host::clock::now().to_rfc3339(), number.to_string()],
        )
    }

    /// **The moment of the change.** It is safe when the line is written: an error behind it says that the change was made.
    ///
    /// `counted`: how much the new store had when all was compared ([`crate::store::ceg::copy::Counts::number`]).
    pub(super) fn mark(&self, counted: u64) -> Result<(), Refused> {
        self.line(MARK, "moved_to_the_ceg_store", counted)?;
        self.cut_wal()
            .map_err(|e| Refused::AfterTheChange(Box::new(e)))
    }

    /// What [`Self::mark`] was told.
    pub(super) fn counted(&self) -> Result<u64, Refused> {
        let said = format!("SELECT checksum FROM {HISTORY} WHERE version = {MARK}");
        let said: String = self.c().query_row(&said, [], |r| r.get(0))?;
        // one that is no number is none that was counted
        Ok(said.parse().unwrap_or_default())
    }

    /// Bring what is in the write-ahead file into the database, **write zeros over it**, and cut it to nothing. SQLite only cuts it, and then what was in it
    /// stays on the disk where nobody sees it.
    pub(super) fn cut_wal(&self) -> Result<(), Refused> {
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

    /// The statements beside whose bytes something else stands than their columns say, as a name that is no text. The old store answers with an error about them.
    pub(super) fn that_do_not_read(&self) -> Sql<HashSet<Id>> {
        let c = self.c();
        let reads = "SELECT group_concat('reads_as(\"' || name || '\", ''' || type || ''')', ' AND ') FROM pragma_table_info('ceg_statements')";
        let reads: String = c.query_row(reads, [], |r| r.get(0))?;
        // and what is made from it: the names that its row gives
        let mut st = c.prepare(&format!(
            "SELECT statement_id FROM ceg_statements WHERE NOT ({reads}) \
             UNION SELECT statement_id FROM ceg_statements WHERE row_id IN \
                (SELECT row_id FROM ceg_row_names WHERE NOT (reads_as(role, 'TEXT') AND reads_as(named_row_id, 'BLOB')))"
        ))?;
        let all = st.query_map([], |r| r.get(0))?;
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
    /// are not held, which the new store cannot have. So both can be asked the same. A damaged row whose place the new store keeps is shown as it lies: both say
    /// that it cannot be read.
    ///
    /// It is a transaction that is taken back: nothing of it comes into the file or beside it, and nothing can be written meanwhile.
    pub(super) fn show_as_moved(&self, without: &[Broken]) -> Result<(), Refused> {
        self.c()
            .execute_batch("PRAGMA cache_spill = OFF; BEGIN IMMEDIATE")?;
        for table in tables().filter(|t| !t.key.is_empty() && !KEEP_THEIR_PLACE.contains(&t.name)) {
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
        // what is in the key can be no text, though it says so. Its bytes are
        let mut gone: Vec<Vec<(&str, Value)>> = vec![];
        let mut st = c.prepare(table.select)?;
        let mut lines = st.query([])?;
        while let Some(line) = lines.next()? {
            if named.contains(&&*table.name_of(line)?) {
                let of = key.iter().map(|column| {
                    Ok(match line.get_ref(&**column)? {
                        ValueRef::Text(text) => ("CAST(? AS TEXT)", Value::Blob(text.to_vec())),
                        ValueRef::Blob(bytes) => ("?", Value::Blob(bytes.to_vec())),
                        ValueRef::Integer(n) => ("?", Value::Integer(n)),
                        ValueRef::Real(n) => ("?", Value::Real(n)),
                        ValueRef::Null => ("?", Value::Null),
                    })
                });
                gone.push(of.collect::<Sql<_>>()?);
            }
        }
        for line in gone {
            let (of, values): (Vec<&str>, Vec<Value>) = line.into_iter().unzip();
            let is_it = key.iter().zip(of).map(|(k, of)| format!("{k} IS {of}"));
            let is_it = is_it.collect::<Vec<_>>().join(" AND ");
            let sql = format!("DELETE FROM {} WHERE {is_it}", table.name);
            c.execute(&sql, rusqlite::params_from_iter(values))?;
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

    /// **Make this device's content master**, as the first use of one would have: there is none, and the names of what is moved need one. Before the mark, so that a move
    /// that is stopped here finds the same one again.
    pub(super) fn make_master(&self) -> Result<(), Refused> {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        let in_use = at_rest_cascade::SEED_IN_USE_SQLITE;
        let in_use: bool = self.c().query_row(in_use, [], |r| r.get(0))?;
        let (kind, key, descriptor) = match at_rest_cascade::content_master_key(!in_use) {
            ContentMasterSource::Hardware { descriptor, .. } => ("hardware", None, descriptor),
            ContentMasterSource::SoftwareFallback { reason } => {
                let fresh = ciris_crypto::random::bytes(32).map(Zeroizing::new);
                let fresh = fresh.map_err(|e| ceg_store::Error::from(std::io::Error::other(e)))?;
                let descriptor = format!("software content-at-rest master ({reason})");
                (
                    "software",
                    Some(Zeroizing::new(B64.encode(&*fresh))),
                    descriptor,
                )
            }
        };
        self.c().execute(
            "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) VALUES (0, ?1, ?2, ?3)",
            rusqlite::params![kind, key.as_ref().map(|k| k.as_str()), descriptor],
        )?;
        Ok(())
    }

    /// Whether something of this row, or this statement, was moved from here.
    pub(super) fn has_statement(&self, row_or_statement: &Id) -> Sql<bool> {
        let there = "SELECT EXISTS (SELECT 1 FROM ceg_statements WHERE statement_id = ?1) \
                     OR EXISTS (SELECT 1 FROM ceg_statements WHERE row_id = ?1)";
        self.c()
            .query_row(there, [&row_or_statement[..]], |r| r.get(0))
    }

    /// Whether the bytes of this hash were moved from here.
    pub(super) fn has_bytes(&self, hash: &Id) -> Sql<bool> {
        let there = "SELECT EXISTS (SELECT 1 FROM federation_blobs WHERE sha256 = ?1)";
        self.c().query_row(there, [&hash[..]], |r| r.get(0))
    }

    /// Whether this secret is in it.
    pub(super) fn has_secret(&self, uuid: &str) -> Sql<bool> {
        let there =
            "SELECT EXISTS (SELECT 1 FROM cirislens_secrets_secrets WHERE secret_uuid = ?1)";
        self.c().query_row(there, [uuid], |r| r.get(0))
    }

    /// Take all that is Persist's out of the file, and every trace of it out of its pages. Each step is a commit of its own, so this goes on where it
    /// was stopped. `step` is called between two of them. What somebody else keeps there stays.
    pub(super) fn empty(&self, step: &mut dyn FnMut()) -> Result<(), Refused> {
        let names = |sql: &str| -> Sql<Vec<String>> {
            let c = self.c();
            let mut st = c.prepare(sql)?;
            let all = st.query_map([], |r| r.get(0))?.collect();
            all
        };
        if self.is_whole()? {
            self.line(EMPTYING, "being_emptied_of_what_was_moved", 0)?;
            self.cut_wal()?;
            step();
        }
        // Tables with nothing or little in them go in one commit: with their indexes they are most of the file's pages, and one by one they would be hundreds of
        // steps, each with its syncs. The others go in steps that keep the write-ahead file small
        let (mut empty, mut filled) = (String::new(), vec![]);
        for (table, _) in TABLES {
            if !self.has_table(table)? {
                continue;
            }
            if self.next_lines(table, FEW_BYTES)?.1 {
                empty += &format!("DROP TABLE {table};");
            } else {
                filled.push(table);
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
            let key = self.key_of(table)?;
            let some = format!(
                "DELETE FROM {table} WHERE ({key}) IN (SELECT {key} FROM {table} ORDER BY {key} LIMIT ?1)"
            );
            loop {
                // one that is longer than that goes alone
                let n = self.next_lines(table, AT_ONCE)?.0.max(1);
                if self.c().execute(&some, [n as i64])? == 0 {
                    break;
                }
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
        point("no page is free");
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
            self.line(EMPTIED, "emptied_of_what_was_moved", 0)?;
            self.cut_wal()?;
            step();
        }
        Ok(())
    }

    /// The columns of this table's key. Some tables have no rowid.
    fn key_of(&self, table: &str) -> Sql<String> {
        // in the order of the key, so that its index gives the lines in it
        let key = "SELECT group_concat(name) FROM (SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk)";
        let key: Option<String> = self.c().query_row(key, [table], |r| r.get(0))?;
        Ok(key.unwrap_or_else(|| "rowid".into()))
    }

    /// How many of this table's next lines, in the order of its key, have at most so many bytes together, and at most [`LINES`] of them; and whether there are no others.
    /// Of a text the number of its characters counts, which is near enough.
    ///
    /// Of the two tables with long bytes these alone are asked for, and `length` reads none of them. A column that stands behind them in the line would make SQLite walk
    /// through all their pages, and this is asked before every step.
    fn next_lines(&self, table: &str, most: u64) -> Sql<(usize, bool)> {
        let key = self.key_of(table)?;
        let c = self.c();
        let of_a_line = match table {
            STATEMENTS => "length(bytes)".to_owned(),
            "federation_blobs" => "coalesce(length(bytes_inline), 0)".to_owned(),
            _ => {
                let all = "SELECT group_concat('coalesce(length(\"' || name || '\"), 0)', ' + ') FROM pragma_table_info(?1)";
                c.query_row(all, [table], |r| r.get(0))?
            }
        };
        let mut st = c.prepare(&format!("SELECT {of_a_line} FROM {table} ORDER BY {key}"))?;
        let (mut n, mut bytes, mut lines) = (0, 0, st.query([])?);
        while let Some(line) = lines.next()? {
            bytes += line.get::<_, i64>(0)?.unsigned_abs();
            if n == LINES || bytes > most {
                return Ok((n, false));
            }
            n += 1;
        }
        Ok((n, true))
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

    fn has_table(&self, table: &str) -> Sql<bool> {
        let there =
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)";
        self.c().query_row(there, [table], |r| r.get(0))
    }

    /// Count again, now that nobody else has the file.
    pub(super) fn look(&self) -> Result<Look, Refused> {
        Ok(count(&self.c(), &self.file)?)
    }
}
