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

use super::tables::{Class, Group, Holds, ReadBy, FROM, TABLES};
use crate::store::ceg::moved;

/// The history's version that says "moved". No migration of SQLite reaches it.
pub const MARK: i32 = 9000;

/// Of a statement beside its bytes: the head of its record, its entries in the index, and the steps in which that grows.
const FOR_EACH_STATEMENT: u64 = 2_500;
/// Of any other line beside what is in it: the names of its columns, the head of its record, its entries in the index.
const FOR_EACH_LINE: u64 = 1_000;
/// For a step of the index, and for the write-ahead file while the old file is emptied and made shorter (`Old::shrink`).
const BESIDE: u64 = 64_000_000;

/// The rows that the new store has no place for, though their table is moved or made again: the table, the condition, and what they are.
const NOT_PLACED: [(&str, &str, &str); 5] = [
    (
        "ceg_statements",
        "index_v = 2",
        "a statement that does not decode",
    ),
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
];

/// The nodes of the graph that telemetry makes (`src/telemetry/sqlite.rs`).
const SUMS: &str = "SELECT count(*) FROM cirisgraph_nodes WHERE node_type IN \
    ('tsdb_summary', 'task_summary', 'conversation_summary', 'trace_summary', 'audit_summary')";

/// What the host says of the tables that stay in the old file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    /// The groups it still uses through this engine. **Nobody asks about a group without rows**, so a host that uses one says it here: the new store has no such
    /// table, and would refuse its first row.
    pub used: Vec<Group>,
    /// Those it does not use any more, and whose rows are to be deleted from the old file, written over like what was moved.
    pub delete: Vec<Group>,
    /// Those it does not use any more, and whose rows it keeps in the old file. **No later erasure of this store reaches them: the host
    /// answers for that.** They are named at every start until the file is gone.
    pub keep: Vec<Group>,
    /// The same choice for the tables of an earlier form that nobody reads.
    pub earlier: Option<Left>,
    /// And for one that this release still reads ([`Stop::StillRead`]), each by its name: **the host can do without what it answers.** The new store says "none" there, or
    /// that it has no such thing.
    pub still_read: Vec<(String, Left)>,
}

/// What becomes of rows that are left over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Left {
    /// They are deleted from the old file, and written over.
    Delete,
    /// They stay, and the host answers for erasing in them.
    Keep,
}

impl Uses {
    /// What the host said of the rows of a group. `None`: nothing, or two things.
    pub(super) fn left(&self, group: Group) -> Option<Left> {
        match (self.delete.contains(&group), self.keep.contains(&group)) {
            (true, false) => Some(Left::Delete),
            (false, true) => Some(Left::Keep),
            _ => None,
        }
    }

    /// What the host said of a table that is still read.
    fn of_one_still_read(&self, table: &str) -> Option<Left> {
        let mut said = self.still_read.iter().filter(|(t, _)| t == table);
        let first = said.next()?.1;
        // two answers are none
        said.all(|(_, left)| *left == first).then_some(first)
    }

    /// Whether the rows of this table are to be deleted, though they are not moved.
    pub(super) fn deletes(&self, table: &str, class: Class) -> bool {
        match class {
            Class::Host(group) => {
                !self.used.contains(&group) && self.left(group) == Some(Left::Delete)
            }
            Class::Earlier {
                read_by: ReadBy::Nobody | ReadBy::Shut,
                ..
            } => self.earlier == Some(Left::Delete),
            Class::Earlier {
                read_by: ReadBy::Door | ReadBy::Public,
                ..
            } => self.of_one_still_read(table) == Some(Left::Delete),
            _ => false,
        }
    }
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
    /// Another version than the move starts from.
    Version(i32),
    /// The file is of the right version, and what its own open adds to the rows that were there before was not finished: the process was killed. The next open
    /// with the old store does the rest.
    NotOpenedToTheEnd,
    /// A table that this release does not know.
    Unknown(String, u64),
    /// Some rows of a moved table have no place.
    NotPlaced(&'static str, &'static str, u64),
    /// Of an earlier form, and something still reads it.
    StillRead(&'static str, u64),
    /// The host uses this group.
    InUse(Group),
    /// There are rows, and the host has not said whether it uses the group, or whether they go or stay.
    NotSaid(Group, u64),
    /// Telemetry's sums stand in the graph, and the host has not said whether it still uses telemetry. They are moved with the graph, whatever it says.
    Sums(u64),
    /// There are rows of an earlier form that nobody reads and that can hold text, and the host has not said whether they go or stay.
    EarlierNotSaid(u64),
    /// This build has no code that moves this table: it was made without what its rows are for.
    NotBuilt(&'static str, u64),
    /// The names of these rows are made with this device's content master, and it cannot be had. Why. Only the move itself says it: a look asks for no key.
    NoMaster(&'static str, u64, String),
    /// Too little room.
    NoRoom,
    /// The system does not say how much is free.
    RoomUnknown,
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
pub fn look(path: &Path, uses: &Uses) -> Result<Look, Error> {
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
        let seen = read(path, uses, true);
        if !has_wal(path)? {
            return with(seen);
        }
    }
    with(read(path, uses, false))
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

fn read(path: &Path, uses: &Uses, untouched: bool) -> Result<Look, Error> {
    count(&open(path, untouched)?, path, uses)
}

/// The same on a connection that is there.
pub(super) fn count(c: &Connection, path: &Path, uses: &Uses) -> Result<Look, Error> {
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
    for name in &there {
        let known = TABLES.iter().any(|(t, _)| t == name);
        if !known && name != HISTORY && !name.starts_with("sqlite_") {
            let quoted = name.replace('"', "\"\"");
            stops.push(Stop::Unknown(
                name.clone(),
                number(&format!("SELECT count(*) FROM \"{quoted}\""))?,
            ));
        }
    }
    let mut of_groups = vec![0; Group::ALL.len()];
    let mut earlier = 0;
    for (name, class) in TABLES {
        if !there.iter().any(|t| t == name) {
            missing.push(name);
            continue;
        }
        let rows = number(&format!("SELECT count(*) FROM {name}"))?;
        tables.push((name, class, rows));
        match class {
            _ if rows == 0 => {}
            Class::Facts
                if !moved::TABLES
                    .iter()
                    .copied()
                    .flatten()
                    .any(|t| t.name == name) =>
            {
                stops.push(Stop::NotBuilt(name, rows));
            }
            Class::Earlier {
                read_by: ReadBy::Door | ReadBy::Public,
                ..
            } => {
                if uses.of_one_still_read(name).is_none() {
                    stops.push(Stop::StillRead(name, rows));
                }
            }
            Class::Earlier {
                text: Holds::Statement | Holds::Words,
                ..
            } => earlier += rows,
            Class::Host(group) => {
                for (n, g) in of_groups.iter_mut().zip(Group::ALL) {
                    *n += if g == group { rows } else { 0 };
                }
            }
            _ => {}
        }
    }
    // an earlier version may lack a column that is asked for
    if version == FROM {
        for (table, which, what) in NOT_PLACED {
            let n = number(&format!("SELECT count(*) FROM {table} WHERE {which}"))?;
            if n > 0 {
                stops.push(Stop::NotPlaced(table, what, n));
            }
        }
    }
    for (group, rows) in Group::ALL.into_iter().zip(of_groups) {
        if uses.used.contains(&group) {
            stops.push(Stop::InUse(group));
        } else if rows > 0 && uses.left(group).is_none() {
            stops.push(Stop::NotSaid(group, rows));
        }
    }

    // Telemetry's own table is empty while its sums stand in the graph, where they are moved with it. Its doors are not in the new store
    let says_nothing =
        !uses.used.contains(&Group::Telemetry) && uses.left(Group::Telemetry).is_none();
    let is_told = |s: &Stop| matches!(s, Stop::NotSaid(Group::Telemetry, _));
    if says_nothing && there.iter().any(|t| t == "cirisgraph_nodes") && !stops.iter().any(is_told) {
        let sums = number(SUMS)?;
        if sums > 0 {
            stops.push(Stop::Sums(sums));
        }
    }
    if earlier > 0 && uses.earlier.is_none() {
        stops.push(Stop::EarlierNotSaid(earlier));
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
    match free {
        // what is moved already needs no room
        _ if version >= MARK => {}
        None => stops.push(Stop::RoomUnknown),
        Some(free) if free < need => stops.push(Stop::NoRoom),
        Some(_) => {}
    }
    Ok(Look {
        version,
        tables,
        missing,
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
            Self::NotOpenedToTheEnd => write!(
                f,
                "the last update of the file was not finished: its next open with the old store does the rest"
            ),
            Self::Unknown(t, n) => write!(f, "{t}: {n} rows, a table that this release does not know"),
            Self::NotPlaced(t, what, n) => {
                write!(f, "{t}: {n} rows without a place in the new store ({what})")
            }
            Self::StillRead(t, n) => write!(
                f,
                "{t}: {n} rows of an earlier form that this release still reads. The host can say that it does without them"
            ),
            Self::InUse(g) => write!(f, "waits for: {}, which the host still uses", g.name()),
            Self::NotSaid(g, n) => write!(
                f,
                "{}: {n} rows. The host has to say whether it still uses them, and if not, whether they are deleted or kept",
                g.name()
            ),
            Self::Sums(n) => write!(
                f,
                "telemetry: {n} of its sums stand in the graph. They are moved with it, and the new store has no door of telemetry that reads them there. \
                 The host has to say whether it still uses telemetry"
            ),
            Self::EarlierNotSaid(n) => write!(
                f,
                "earlier: {n} rows of an earlier form that this release neither reads nor erases, in tables that can hold text. \
                 The host has to say whether they are deleted or kept"
            ),
            Self::NotBuilt(t, n) => {
                write!(f, "{t}: {n} rows, and this build has no code that moves them")
            }
            Self::NoMaster(t, n, why) => write!(
                f,
                "{t}: {n} rows whose names are made with this device's content master, and it cannot be had: {why}"
            ),
            Self::NoRoom => write!(f, "too little room"),
            Self::RoomUnknown => write!(f, "the system does not say how much room is free"),
        }
    }
}

impl fmt::Display for Look {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        type Which = fn(Class) -> bool;
        let parts: [(&str, Which); 5] = [
            ("the statements", |c| c == Class::Statements),
            ("this device's facts and bytes", |c| c == Class::Facts),
            ("made again", |c| c == Class::MadeAgain),
            ("stay in the old file", |c| {
                matches!(c, Class::Host(_) | Class::Own)
            }),
            ("of an earlier form", |c| matches!(c, Class::Earlier { .. })),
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
                match class {
                    Class::Host(g) => write!(f, "  ({})", g.name())?,
                    Class::Earlier { read_by, text } => {
                        let read = match read_by {
                            ReadBy::Door => "still read",
                            ReadBy::Shut => "read only behind a door that is shut",
                            ReadBy::Public => "a public function reads it",
                            ReadBy::Nobody => "this release neither reads nor erases it",
                        };
                        let text = match text {
                            Holds::Statement => "can hold a statement's text",
                            Holds::Words => "can hold words",
                            Holds::Neither => "holds no text",
                        };
                        write!(f, "  ({read}; {text})")?;
                    }
                    _ => {}
                }
                writeln!(f)?;
            }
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
