//! **What would a move of this file meet?** Counts by table, what would stop the move, and the room it needs.
//!
//! - **It writes neither the database nor its write-ahead file**, and runs no migration. It may run beside a node that uses the file.
//!   Then it reads as any reader does, and leaves its marks in the `-shm` file, which holds nothing but such marks.
//!   Where no write-ahead file is there it touches nothing at all.
//! - **Each count is a read of its own.** A long one would keep the node from cutting its write-ahead file, and that is how an
//!   erasure ends. So on a node that is working the counts are of slightly different moments.
//! - **It says names of tables and numbers, never what is in a row.**
use std::fmt;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use super::tables::{Class, FROM, TABLES};
use crate::store::ceg::moved;

/// The history's version that says "moved". No migration of SQLite reaches it.
pub const MARK: i32 = 9000;

/// Of a statement beside its bytes: the head of its record, its entries in the index, and the steps in which that grows.
const FOR_EACH_STATEMENT: u64 = 2_500;
/// Of any other line beside what is in it: the names of its columns, the head of its record, its entries in the index.
const FOR_EACH_LINE: u64 = 1_000;
/// For a step of the index, and for the write-ahead file while the old file is emptied and made shorter (`Old::shrink`).
const BESIDE: u64 = 64_000_000;

/// The rows that the new store has no place for, though their table is moved or made again: the table, the condition, and what they are. Nothing comes of them, and
/// they go with the content of the old file.
const NO_PLACE: [(&str, &str, &str); 5] = [
    (
        "federation_keys",
        "edition <> 2",
        "a key of an earlier form",
    ),
    (
        "federation_attestations",
        "tier <> 'local' OR dimension IS NULL OR substr(dimension, 1, 10) <> 'hard_case:'",
        "an attestation that is no hard case",
    ),
    (
        "transport_destinations",
        "signed_envelope IS NOT NULL",
        "a signed route",
    ),
    (
        "hard_case_events",
        "NOT EXISTS (SELECT 1 FROM federation_attestations a WHERE a.attestation_id = hard_case_events.attestation_id)",
        "an event without the row that it is made from",
    ),
    // as the agent said on 1 January 2027: it makes the first two anew, and the audit's own chain has the third
    (
        "cirisgraph_nodes",
        "node_type = 'tsdb_data' AND node_id GLOB 'metric_*' \
         OR node_type IN ('tsdb_summary', 'task_summary', 'conversation_summary', 'trace_summary', 'audit_summary') \
         OR node_type = 'audit_entry' AND scope = 'LOCAL' AND (node_id GLOB 'audit_*' OR node_id GLOB 'incident_*')",
        "a measurement, a summary of some, or a second copy of the audit's entries",
    ),
];

/// Which nodes of the graph stay behind.
#[cfg(all(any(test, feature = "ceg-under-test"), feature = "cirisgraph"))]
pub(super) fn nodes_left() -> &'static str {
    let of = NO_PLACE.iter().find(|n| n.0 == "cirisgraph_nodes");
    of.expect("the graph's nodes are in the list").1
}

/// Why nothing could be counted.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// There is no such file.
    #[error("there is no file at this path")]
    NotThere,
    /// It holds no history of Persist's migrations, or is no database.
    #[error("this is no store of Persist")]
    NotPersists,
    /// SQLite's error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The system's.
    #[error("the file: {0}")]
    Io(#[from] std::io::Error),
}

/// A reason for which a move would not begin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// It was moved already.
    Moved,
    /// Another version than the move starts from. An earlier one is brought to it first, by the move itself.
    Version(i32),
    /// The file is of the right version, and what an open adds to the rows that were there before was not finished: the process was killed. The move does the rest first.
    NotOpenedToTheEnd,
    /// This build has no code that moves this table: it was made without what its rows are for.
    NotBuilt(&'static str, u64),
    /// The names of these rows are made with this device's content master, and it cannot be had. Why. Only the move itself says it: a look asks for no key.
    NoMaster(&'static str, u64, String),
    /// Too little room.
    NoRoom,
}

/// What is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    /// The last migration of the file.
    pub version: i32,
    /// The rows of each table that is there, by name.
    pub tables: Vec<(&'static str, Class, u64)>,
    /// Tables of the list that are not there: the file is of an earlier version.
    pub missing: Vec<&'static str>,
    /// Tables that are not Persist's, and their rows. They stay in the old file, and nothing touches them.
    pub others: Vec<(String, u64)>,
    /// Rows of moved tables for which the new store has no place: the table, what they are, how many.
    pub no_place: Vec<(&'static str, &'static str, u64)>,
    /// The bytes of the statements.
    pub statement_bytes: u64,
    /// The bytes of the blobs that are kept in the file.
    pub blob_bytes: u64,
    /// The length of the database file.
    pub file_bytes: u64,
    /// The lengths of the files beside it, `-wal` and `-shm`, before this look opened it. Both can hold texts, and a move writes over them.
    pub beside_bytes: [u64; 2],
    /// What a move needs beside the old file. Where something else stops it already, without what is in the lines of the facts: nobody reads them for that.
    pub need: u64,
    /// What is free there, if the system says.
    pub free: Option<u64>,
    /// What would stop a move. Empty: nothing that this look can see.
    pub stops: Vec<Stop>,
}

/// Look at the SQLite store at `path`.
///
/// # Errors
/// The file is not there, is no store of Persist, or cannot be read.
pub fn look(path: &Path) -> Result<Look, Error> {
    if !path.is_file() {
        return Err(Error::NotThere);
    }
    let beside_bytes = beside_bytes(path);
    let with = |seen: Result<Look, Error>| {
        seen.map(|seen| Look {
            beside_bytes,
            ..seen
        })
    };
    // a file without a write-ahead file is whole in itself, until somebody opens it
    if !has_wal(path)? {
        let seen = read(path, true);
        if !has_wal(path)? {
            return with(seen);
        }
    }
    with(read(path, false))
}

/// The last migration of the file at `path`, and nothing else of it. As [`look`] it writes nothing.
pub(super) fn version_of(path: &Path) -> Result<i32, Error> {
    let of = |untouched| {
        let c = open(path, untouched)?;
        history(&c)?.ok_or(Error::NotPersists)
    };
    if !has_wal(path)? {
        let version = of(true);
        if !has_wal(path)? {
            return version;
        }
    }
    of(false)
}

/// The last line of the history, of a store of Persist.
fn history(c: &Connection) -> Result<Option<i32>, Error> {
    let there = "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)";
    let there = match c.query_row(there, [HISTORY], |r| r.get::<_, bool>(0)) {
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) => false,
        there => there?,
    };
    if !there {
        return Ok(None);
    }
    Ok(
        c.query_row(&format!("SELECT max(version) FROM {HISTORY}"), [], |r| {
            r.get(0)
        })?,
    )
}

const HISTORY: &str = "refinery_schema_history";

fn beside_bytes(path: &Path) -> [u64; 2] {
    let file = itself(path);
    ["-wal", "-shm"].map(|end| std::fs::metadata(beside(&file, end)).map_or(0, |m| m.len()))
}

/// The file itself, where `path` is a link to it, also to one that is not there: SQLite keeps `-wal` and `-shm` beside the file, and not beside the link.
pub(super) fn itself(path: &Path) -> PathBuf {
    let mut file = path.to_owned();
    // as many as a system follows
    for _ in 0..40 {
        let Ok(to) = std::fs::read_link(&file) else {
            break;
        };
        // a whole path takes the place of the folder
        file = file.parent().map_or_else(|| to.clone(), |f| f.join(&to));
    }
    file
}

/// The file that SQLite opens for this path. One that begins with `file:` is an address for it: a host behind two slashes, a query behind `?`, and `%41` for an `A`.
pub(crate) fn file_of(path: &str) -> PathBuf {
    let Some(address) = path.strip_prefix("file:") else {
        return path.into();
    };
    let address = match address.strip_prefix("//") {
        Some(behind) => behind.find('/').map_or("", |at| &behind[at..]),
        None => address,
    };
    let mut rest = address.split(['?', '#']).next().unwrap_or("").as_bytes();
    let mut file = vec![];
    while let [first, behind @ ..] = rest {
        let of_two = |two: &[u8]| u8::from_str_radix(std::str::from_utf8(two).ok()?, 16).ok();
        let two = behind.get(..2).filter(|_| *first == b'%');
        (file, rest) = match two.and_then(of_two) {
            Some(byte) => ([&file[..], &[byte]].concat(), &behind[2..]),
            None => ([&file[..], &[*first]].concat(), behind),
        };
    }
    let file = String::from_utf8_lossy(&file).into_owned();
    // `file:///C:/store.db`
    #[cfg(windows)]
    let file = match file.as_bytes() {
        [b'/', drive, b':', ..] if drive.is_ascii_alphabetic() => file[1..].to_owned(),
        _ => file,
    };
    file.into()
}

pub(super) fn beside(path: &Path, end: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(end);
    name.into()
}

/// Is something in the write-ahead file, which a read of the database alone would not see?
pub(super) fn has_wal(path: &Path) -> std::io::Result<bool> {
    match std::fs::metadata(beside(&itself(path), "-wal")) {
        Ok(m) => Ok(m.len() > 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn open(path: &Path, untouched: bool) -> Result<Connection, Error> {
    let path = std::path::absolute(path)?;
    let mut name = String::from("file:");
    let text = path.to_string_lossy().replace('\\', "/");
    if !text.starts_with('/') {
        name.push('/');
    }
    for c in text.chars() {
        match c {
            '%' => name.push_str("%25"),
            '?' => name.push_str("%3f"),
            '#' => name.push_str("%23"),
            c => name.push(c),
        }
    }
    name.push_str("?mode=ro");
    if untouched {
        name.push_str("&immutable=1");
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let c = Connection::open_with_flags(name, flags)?;
    // by PRAGMA: the function for it does not link with the SQLite of Apple's systems (`sqlite_erasure_floor.rs`)
    c.execute_batch(
        "PRAGMA busy_timeout = 5000; PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;",
    )?;
    Ok(c)
}

/// Whether a row waits for what the old store's open adds to those that were there before a migration (`backfill_sqlite`, `fill_room_rows_sqlite`).
fn not_finished() -> String {
    let [a, b] = crate::federation::edition2::index_reads::room_families();
    format!(
        "SELECT EXISTS (SELECT 1 FROM ceg_statements WHERE index_v = 0) \
         OR EXISTS (SELECT 1 FROM ceg_statements s WHERE s.family IN ('{a}', '{b}') \
         AND NOT EXISTS (SELECT 1 FROM ceg_room_rows r WHERE r.statement_id = s.statement_id))"
    )
}

/// Whether the file is as the move starts from it, or was moved: nothing has to be added to it first. Of a file that cannot be read now this says yes, for whoever takes
/// it says what it is.
pub(super) fn is_finished(path: &Path, version: &Result<i32, Error>) -> Result<bool, Error> {
    match version {
        Ok(MARK..) => Ok(true),
        Ok(FROM) => {
            use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
            let left = open(path, false)?.query_row(&not_finished(), [], |r| r.get::<_, bool>(0));
            match left {
                // somebody holds it
                Err(e) if matches!(e.sqlite_error_code(), Some(DatabaseBusy | DatabaseLocked)) => {
                    Ok(true)
                }
                left => Ok(!left?),
            }
        }
        Ok(_) | Err(Error::NotPersists) => Ok(false),
        Err(_) => Ok(true),
    }
}

fn read(path: &Path, untouched: bool) -> Result<Look, Error> {
    count(&open(path, untouched)?, path)
}

/// The same on a connection that is there.
pub(super) fn count(c: &Connection, path: &Path) -> Result<Look, Error> {
    let number = |sql: &str| -> rusqlite::Result<u64> {
        let n: Option<i64> = c.query_row(sql, [], |r| r.get(0))?;
        Ok(n.unwrap_or(0).unsigned_abs())
    };
    let there: Vec<String> =
        match c.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name") {
            Ok(mut st) => st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?,
            Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) => {
                return Err(Error::NotPersists)
            }
            Err(e) => return Err(e.into()),
        };
    let version = history(c)?.ok_or(Error::NotPersists)?;

    let (mut tables, mut missing, mut stops) = (vec![], vec![], vec![]);
    match version {
        // with the mark, or a line behind it
        MARK.. => stops.push(Stop::Moved),
        FROM if number(&not_finished())? > 0 => stops.push(Stop::NotOpenedToTheEnd),
        FROM => {}
        other => stops.push(Stop::Version(other)),
    }
    let mut others = vec![];
    for name in &there {
        let known = TABLES.iter().any(|(t, _)| t == name);
        if !known && name != HISTORY && !name.starts_with("sqlite_") {
            let quoted = name.replace('"', "\"\"");
            let rows = number(&format!("SELECT count(*) FROM \"{quoted}\""))?;
            others.push((name.clone(), rows));
        }
    }
    let has_a_part = |name| moved::TABLES.into_iter().flatten().any(|t| t.name == name);
    for (name, class) in TABLES {
        if !there.iter().any(|t| t == name) {
            missing.push(name);
            continue;
        }
        let rows = number(&format!("SELECT count(*) FROM {name}"))?;
        tables.push((name, class, rows));
        if rows > 0 && class == Class::Facts && !has_a_part(name) {
            stops.push(Stop::NotBuilt(name, rows));
        }
    }
    let mut no_place = vec![];
    // an earlier version may lack a column that is asked for
    if version == FROM {
        for (table, which, what) in NO_PLACE {
            let n = number(&format!("SELECT count(*) FROM {table} WHERE {which}"))?;
            if n > 0 {
                no_place.push((table, what, n));
            }
        }
    }

    let bytes_of = |table: &str, column: &str| {
        if there.iter().any(|t| t == table) {
            number(&format!("SELECT sum(length({column})) FROM {table}"))
        } else {
            Ok(0)
        }
    };
    let statement_bytes = bytes_of("ceg_statements", "bytes")?;
    let blob_bytes = bytes_of("federation_blobs", "bytes_inline")?;
    // All else that is in the lines that become facts. That means to read them, so it is done only where nothing else stops a move. The other columns of a blob stand behind its
    // bytes, and are short
    let mut in_lines = 0;
    let of_facts =
        |t: &&(&str, Class, u64)| t.1 == Class::Facts && t.2 > 0 && t.0 != "federation_blobs";
    for (table, _, _) in tables.iter().filter(|t| stops.is_empty() && of_facts(t)) {
        let of_a_line =
            "SELECT group_concat(CASE type WHEN 'BLOB' THEN 'coalesce(length(\"' || name || '\"), 0)' \
             ELSE 'coalesce(length(CAST(\"' || name || '\" AS BLOB)), 0)' END, ' + ') FROM pragma_table_info(?1)";
        let of_a_line: String = c.query_row(of_a_line, [table], |r| r.get(0))?;
        in_lines += number(&format!("SELECT sum({of_a_line}) FROM {table}"))?;
    }
    let rows_of = |class| -> u64 { tables.iter().filter(|t| t.1 == class).map(|t| t.2).sum() };
    let need = statement_bytes
        + FOR_EACH_STATEMENT * rows_of(Class::Statements)
        + blob_bytes
        + blob_bytes / 100
        + in_lines
        + FOR_EACH_LINE * rows_of(Class::Facts)
        + BESIDE;
    let folder = std::path::absolute(path)?;
    let free = folder.parent().and_then(free_in);
    // What is moved already needs no room. Where the system does not say how much is free, it is tried
    if version < MARK && free.is_some_and(|free| free < need) {
        stops.push(Stop::NoRoom);
    }
    Ok(Look {
        version,
        tables,
        missing,
        others,
        no_place,
        statement_bytes,
        blob_bytes,
        file_bytes: std::fs::metadata(path)?.len(),
        beside_bytes: beside_bytes(path),
        need,
        free,
        stops,
    })
}

#[cfg(feature = "host")]
fn free_in(folder: &Path) -> Option<u64> {
    use crate::federation::FreeBytesSource as _;
    crate::federation::StatvfsFreeBytes.free_bytes(folder).ok()
}

#[cfg(not(feature = "host"))]
fn free_in(_: &Path) -> Option<u64> {
    None
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Moved => write!(f, "it was moved already: this is what is left of the old file"),
            Self::Version(v) if *v < 300 => write!(
                f,
                "V{v} is a store of the first edition, which no release since v62 reads"
            ),
            Self::Version(v) => write!(
                f,
                "the file is at V{v} and the move starts from V{FROM}. The counts are of what is there"
            ),
            Self::NotOpenedToTheEnd => {
                write!(f, "the last update of the file was not finished. The move does the rest first")
            }
            Self::NotBuilt(t, n) => {
                write!(f, "{t}: {n} rows, and this build has no code that moves them")
            }
            Self::NoMaster(t, n, why) => write!(
                f,
                "{t}: {n} rows whose names are made with this device's content master, and it cannot be had: {why}"
            ),
            Self::NoRoom => write!(f, "too little room"),
        }
    }
}

impl fmt::Display for Look {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        type Which = fn(Class) -> bool;
        let parts: [(&str, Which); 4] = [
            ("the statements", |c| c == Class::Statements),
            ("this device's facts and bytes", |c| c == Class::Facts),
            ("made again", |c| c == Class::MadeAgain),
            ("not carried over", |c| matches!(c, Class::Left(_))),
        ];
        writeln!(f, "V{}, a file of {} bytes", self.version, self.file_bytes)?;
        for (end, bytes) in ["-wal", "-shm"].into_iter().zip(self.beside_bytes) {
            if bytes > 0 {
                writeln!(f, "beside it {end}, {bytes} bytes: a move writes over it")?;
            }
        }
        for (title, which) in parts {
            let of: Vec<_> = self.tables.iter().filter(|t| which(t.1)).collect();
            let rows: u64 = of.iter().map(|t| t.2).sum();
            writeln!(f, "\n{title}: {} tables, {rows} rows", of.len())?;
            for (name, class, rows) in of.into_iter().filter(|t| t.2 > 0) {
                write!(f, "  {rows:>10}  {name}")?;
                if let Class::Left(why) = class {
                    write!(f, "  ({why})")?;
                }
                writeln!(f)?;
            }
        }
        for (table, what, rows) in &self.no_place {
            writeln!(
                f,
                "\n{table}: {rows} rows that are not carried over ({what})"
            )?;
        }
        for (table, rows) in &self.others {
            writeln!(
                f,
                "\n{table}: {rows} rows of a table that is not Persist's. It stays"
            )?;
        }
        if !self.missing.is_empty() {
            writeln!(f, "\nnot there: {}", self.missing.join(", "))?;
        }
        writeln!(
            f,
            "\nbytes of statements {}, of blobs {}",
            self.statement_bytes, self.blob_bytes
        )?;
        write!(f, "room: a move needs {} bytes, ", self.need)?;
        match self.free {
            Some(free) => writeln!(f, "{free} are free")?,
            None => writeln!(f, "and how much is free is not known")?,
        }
        if self.stops.is_empty() {
            return writeln!(
                f,
                "\nnothing that can be counted would stop a move. Damage was not looked for"
            );
        }
        writeln!(f, "\nwould stop a move:")?;
        self.stops.iter().try_for_each(|s| writeln!(f, "  {s}"))
    }
}
