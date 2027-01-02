//! **Move an SQLite store into the CEG store**, one way, going on where it was stopped (`design/ceg-store/step4/MOVE.md`).
//!
//! An open of the folder [`folder_of`] does it by itself (`at_open`). The old store is in use until one commit writes the mark into it. All is compared before that.
//!
//! The statements go first, in order of arrival. Then come the lines of the tables of facts, as the parts of the new store make facts of them
//! (`src/store/ceg/moved/`), with the bytes that they carry.
//!
//! **The content of the old file stays until the next start**, which reads all of the new store first ([`Kept`]).
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use ceg_store::types::{Id, Space};
use sha2::{Digest as _, Sha256};

#[cfg(any(test, feature = "ceg-under-test"))]
use super::answers::the_same;
use super::facts::{Fact, Given, Table};
use super::look::{beside, is_finished, itself, version_of, Look, Stop, MARK};
use super::old::{Known, NotMoved, Old};
use super::tables::Class;
use crate::federation::edition2::receipts::statement_id_of;
use crate::store::ceg::copy::{
    self, has_something, Copy, LeftAtMove, Moved, Says, ToLookAt, LEFT, PLACES,
};
use crate::store::ceg::moved;

pub(super) const STATEMENTS: &str = "ceg_statements";
/// So many statements are one batch.
const BATCH: usize = 256;
/// A batch of facts is written when it has so many, or so many bytes. A line's facts are never in two.
const FACTS: usize = 256;
const BYTES: usize = 1 << 20;
/// After a move that ended with a full disk, so much more has to be free than it began with.
const MORE_ROOM: u64 = 16_000_000;
/// So many damaged rows of a table are left out without the host's word, or one in a hundred of its rows.
const FEW: usize = 3;

/// How it is to be done. The default is what an open does.
#[derive(Clone, Debug, Default)]
pub struct How {
    /// Do all but the change, then wipe the copy: a rehearsal.
    pub rehearse: bool,
    /// **Go on without the damaged rows, however many there are** ([`Refused::Damaged`]). A few are always left out. The new store keeps their names as a known loss.
    pub without_damaged: bool,
    /// Try again although this version of Persist found a difference before ([`Refused::DiffersAsBefore`]), or ran out of room with as much free as now. A rehearsal
    /// always tries.
    pub again: bool,
}

/// A row of the old store that is damaged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    /// Its table.
    pub table: &'static str,
    /// Its key, in hex. Of a key of several columns, each behind its length. Empty: what the whole table says and no single row.
    pub key: String,
    /// What is wrong with it.
    pub kind: Kind,
}

/// What is wrong with a damaged row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The bytes of a statement are not those of its id, or the bytes of a blob not those of its hash.
    Bytes,
    /// The bytes of a statement are whole, and the id of the row that is kept beside them is not theirs, or something else that is kept there does not read.
    Row,
    /// SQLite gives something else than such a column has.
    Unreadable,
}

impl Kind {
    /// The word for it that the new store keeps.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Row => "row",
            Self::Unreadable => "unreadable",
        }
    }
}

impl Broken {
    /// What it means to go on without it.
    #[must_use]
    pub fn loses(&self) -> &'static str {
        match self.kind {
            _ if self.table != STATEMENTS => {
                "it is a record of this device, and nobody can offer it again. From then on the new store says at every start that records are lost: it does not know any more what it does not hold, and what would delete by such a \"no\" waits"
            }
            Kind::Row => {
                "the statement counts as not held until somebody offers it again. Its bytes are whole in the old store, so the host can take them from there before"
            }
            Kind::Bytes | Kind::Unreadable => {
                "the statement counts as not held until a peer offers it again. If nobody else has it, it is gone. If it took something away (a withdrawal, a takedown, a revocation), that is there again until then"
            }
        }
    }
}

/// Where the move is, as [`super::under_way`] says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// The old file is brought to the last form that SQLite's stores had, and read from end to end.
    Beginning,
    /// So many statements of so many are in the new store.
    Statements(u64, u64),
    /// So many rows of so many of the other tables are in it, with their bytes.
    Facts(u64, u64),
    /// So many questions were asked of both stores.
    Asked(u64),
    /// So many of so many were compared, statements and other rows.
    Compared(u64, u64),
    /// The store was moved at a start before, and the old file is not emptied yet: all of the new store is read before something goes out of the old one. Much in blobs
    /// takes its time.
    Looking,
    /// The old file is being emptied. It can be cut off and gone on with.
    Emptying,
}

/// Which store to open now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// There is no older store at this path and no folder: a new node.
    Fresh,
    /// The new store in this folder is in use.
    New {
        /// The folder.
        folder: PathBuf,
        /// What is in the old file now.
        old: OldFile,
    },
    /// A rehearsal went through. The old store is in use, and nothing of the copy is left.
    Rehearsed {
        /// What was looked at before.
        look: Box<Look>,
        /// How many statements were moved and compared.
        statements: u64,
        /// How many rows of the other tables.
        rows: u64,
        /// The damaged rows that were left out.
        without: Vec<Broken>,
        /// Whether nothing of the copy can come back, and what stood beside the old file (`-wal`, `-shm`) was written over. False on a volume that does not
        /// keep syncs.
        wiped_for_good: bool,
    },
}

/// What is in the file of the older store after the change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OldFile {
    /// Nothing of Persist's, or there is no such file any more.
    Empty,
    /// **All that was moved, for it was moved at this start.** The next start reads all of the new store and empties the file then. Something that is in it and is erased
    /// before that empties it first.
    Whole,
    /// **It could not be emptied, and each start tries again. Or the new store was found not whole at a start: then it stays as it is, for it may have what is lost there**, and
    /// what the new store had lost of statements and bytes was taken from it. Why. Something that is in it and is erased still empties it.
    Holds(String),
}

/// **The old file behind the change, with what is still in it.** This process holds it, so nobody else comes to it; but where somebody had it open at the start it has to
/// be taken first.
pub(crate) struct Kept {
    file: PathBuf,
    held: Option<Old>,
}

/// What is about to be erased in the new store.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Goes<'a> {
    /// A row with all its statements, or one statement.
    Statement(&'a Id),
    /// Bytes.
    Bytes(&'a Id),
    /// A secret of the agent, by its uuid.
    Secret(&'a str),
    /// Something of which the old file cannot be asked, or much at once.
    Another,
}

impl Kept {
    /// **Before something is erased for good**: where the old file can have it, the file is emptied. Whether nothing is in it any more.
    ///
    /// # Errors
    /// Somebody has it open, or it could not be emptied: what is to go would still be there.
    pub(crate) fn goes_first(&mut self, what: Goes<'_>) -> Result<bool, Refused> {
        if self.held.is_none() {
            self.held = Some(Old::take(&self.file)?);
        }
        let held = self.held.as_ref().expect("it was taken");
        // one without the mark was put there since, and is none of this store's
        if !held.is_marked()? || held.is_emptied()? {
            return Ok(true);
        }
        let has = match what {
            Goes::Statement(id) => held.has_statement(id)?,
            Goes::Bytes(hash) => held.has_bytes(hash)?,
            // where it does not answer, it may have it
            Goes::Secret(uuid) => held.has_secret(uuid).unwrap_or(true),
            Goes::Another => true,
        };
        if has {
            tracing::info!("something is erased that the older store's file has too: that file is emptied first");
            empty_it(held)?;
        }
        Ok(has)
    }
}

/// Why the old store stays the one in use, or why no store can be said to be in use.
#[derive(Debug)]
pub enum Refused {
    /// Something would stop a move. Nothing was written.
    Stops(Box<Look>),
    /// Another process has the old file open, or a move of it is running.
    InUse,
    /// The host stopped it. What is there of the copy stays, and the next call goes on.
    Stopped,
    /// The new store's volume became full. The copy was wiped. The next call begins again only when more is free than this one had ([`Stop::NoRoom`]).
    Full,
    /// The old file could not be brought to the form that the move starts from, or it is no store of Persist's, or it is one that must not go.
    Old(Box<crate::store::Error>),
    /// **Too many rows of a table of the old store are damaged**, so many that it may be this program that cannot read them: all that are damaged. Nothing was changed.
    /// The host can say that it does without them ([`How::without_damaged`]).
    Damaged(Vec<Broken>),
    /// The old file itself is damaged, as SQLite says here. No row can be named, so the move cannot go on without one.
    FileDamaged(String),
    /// The new store does not answer as the old one: what was asked, and about what. The copy was wiped, and the next call says so without doing all again.
    Differs(&'static str, String),
    /// **This version of Persist found a difference at a call before, and nothing was done now.** What it was. Another version tries again, or the host's word
    /// ([`How::again`]).
    DiffersAsBefore(String),
    /// **The change was made, and the new store is the one in use**, but it could not be told so, for this reason: a full disk, for example. Neither store opens
    /// before the next call has done it. Nothing is lost.
    AfterTheChange(Box<Refused>),
    /// Which store is in use cannot be said. Neither is to be opened before somebody has looked.
    Unclear(&'static str),
    /// SQLite's error.
    Sqlite(rusqlite::Error),
    /// The new store's.
    Store(ceg_store::Error),
    /// The look's.
    Look(super::look::Error),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stops(look) => {
                write!(f, "it does not begin:")?;
                look.stops.iter().try_for_each(|s| write!(f, " {s};"))?;
                match look.free {
                    Some(free) if look.stops.contains(&Stop::NoRoom) => {
                        write!(f, " it needs {} bytes beside the old file, and {free} are free", look.need)
                    }
                    _ => Ok(()),
                }
            }
            Self::InUse => f.write_str("another process has the old store open, or is moving it"),
            Self::Stopped => f.write_str("the host stopped it. The next call goes on"),
            Self::Full => {
                f.write_str("the disk is full. The copy was taken away and the old store is in use")
            }
            Self::Old(e) => write!(f, "the old store: {e}"),
            Self::Damaged(rows) => {
                write!(f, "too much of the old store is damaged, or cannot be read by this version. Nothing was changed: {} rows,", rows.len())?;
                let some = rows.iter().take(20);
                some.into_iter().try_for_each(|b| write!(f, " {} {} ({});", b.table, b.key, b.kind.name()))
            }
            Self::FileDamaged(why) => {
                write!(f, "the old store's file is damaged. It stays in use as it is: {why}")
            }
            Self::Differs(what, about) => {
                write!(f, "the new store answers {what} otherwise about {about}. The old store stays in use")
            }
            Self::DiffersAsBefore(what) => write!(
                f,
                "this version of Persist found before: {what}. Nothing was tried again"
            ),
            Self::AfterTheChange(why) => write!(
                f,
                "the store was moved and the new one is in use, but it could not be told so ({why}). Call the move again"
            ),
            Self::Unclear(why) => write!(f, "it cannot be said which store is in use: {why}"),
            Self::Sqlite(e) => write!(f, "the old store: {e}"),
            Self::Store(e) => write!(f, "the new store: {e}"),
            Self::Look(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Refused {}

impl From<rusqlite::Error> for Refused {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}
impl From<ceg_store::Error> for Refused {
    fn from(e: ceg_store::Error) -> Self {
        match e {
            ceg_store::Error::Full => Self::Full,
            ceg_store::Error::Locked => Self::InUse,
            e => Self::Store(e),
        }
    }
}
impl From<super::look::Error> for Refused {
    fn from(e: super::look::Error) -> Self {
        Self::Look(e)
    }
}

/// The folder of the new store, beside the old file. Beside the file itself where `old` is a link to it, so that it is one folder by whatever name somebody opens
/// the file.
#[must_use]
pub fn folder_of(old: &Path) -> PathBuf {
    beside(&itself(old), END)
}

/// The end of its name.
const END: &str = ".ceg";

/// The file beside the old one that says which version of Persist found a difference, and what it was.
fn difference_of(old: &Path) -> PathBuf {
    beside(old, ".ceg-differs")
}

/// The file beside the old one that says how much was free when a move began that ended with a full disk.
fn full_of(old: &Path) -> PathBuf {
    beside(old, ".ceg-full")
}

/// What this version wrote into a file beside the old one. Of a file that does not read nothing is believed.
fn said_in(file: &Path) -> Option<String> {
    let said = std::fs::read_to_string(file).ok()?;
    let (version, what) = said.split_once('\n')?;
    (version == env!("CARGO_PKG_VERSION")).then(|| what.trim().to_owned())
}

/// Write it. Without it the next start does all again, and comes to the same.
fn say_in(file: &Path, what: &dyn fmt::Display) {
    let said = format!("{}\n{what}\n", env!("CARGO_PKG_VERSION"));
    if let Err(e) = std::fs::write(file, said) {
        tracing::warn!(error = %e, "why the move ended could not be written down");
    }
}

/// What is in the new store's folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Folder {
    /// It is not there, or has nothing in it but a lock.
    Nothing,
    /// A copy, whole or in part.
    Copy,
    /// A store that says of itself that it is no copy, or says nothing.
    Store,
}

fn folder(folder: &Path) -> Result<Folder, Refused> {
    Ok(match copy::says(folder)? {
        Says::Copy => Folder::Copy,
        Says::InUse => Folder::Store,
        Says::Nothing if has_something(folder)? => Folder::Store,
        Says::Nothing => Folder::Nothing,
    })
}

/// Whether the old file is there. What is neither a file nor gone is an error, as a folder that somebody may not read: to take it for gone would begin a new node.
fn is_there(file: &Path) -> Result<bool, Refused> {
    match std::fs::metadata(file) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(Refused::Unclear(
            "at the old store's path is something else than a file",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(super::look::Error::Io(e).into()),
    }
}

/// What a call comes to, and the old file where something is in it still.
pub(crate) type Came = (Outcome, Option<Kept>);

/// **Move the store at `old`**, or go on with a move, or say that it was moved. It blocks; `tell` hears of each batch and can stop it there.
///
/// # Errors
/// [`Refused`]. After every one but `Unclear` and `AfterTheChange` the old store is in use, and nothing was deleted from it.
pub(crate) fn move_it(
    old: &Path,
    how: &How,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Came, Refused> {
    let (given, old) = (old, &*itself(old));
    let new = folder_of(old);
    let there = folder(&new)?;
    let in_use = |old| {
        (
            Outcome::New {
                folder: folder_of(given),
                old,
            },
            None,
        )
    };
    if !is_there(old)? {
        return match there {
            // its volume may come back
            Folder::Nothing if given != old => Err(Refused::Unclear(
                "the old store's path is a link to a file that is not there",
            )),
            Folder::Nothing => Ok((Outcome::Fresh, None)),
            Folder::Store => {
                copy::forget_the_file(&new);
                Ok(in_use(OldFile::Empty))
            }
            Folder::Copy => Err(Refused::Unclear(
                "the old store is gone, and the new one was not moved to its end",
            )),
        };
    }
    // nothing that can be seen without the lock is believed later, but this needs none and writes nothing
    let mut version = version_of(old);
    // Beside a store that is in use an old file without the mark was put back, and nothing is done to it
    if there != Folder::Store && !is_finished(old, &version)? {
        let _ = tell(At::Beginning);
        if !super::earlier::brought_up(old).map_err(|e| Refused::Old(Box::new(e)))? {
            return match there {
                Folder::Nothing => Ok((Outcome::Fresh, None)),
                _ => Err(Refused::Unclear(
                    "the old store's file is empty, and the new one was not moved to its end",
                )),
            };
        }
        version = version_of(old);
    }
    point("nobody holds it yet");
    let taken = Old::take(old).and_then(|held| Ok((held.is_marked()?, held)));
    let (marked, held) = match taken {
        Ok(taken) => taken,
        // The store in the folder says of itself that it is no copy, so the change was made and told. What is left of the old one stops no node: a reader of
        // it, or damage. Only an old file that can be seen to have no mark does, for that was put back.
        Err(e) if there == Folder::Store && !matches!(version, Ok(version) if version < MARK) => {
            tracing::error!(error = %e, "what is left of the old store could not be looked at");
            let (file, held) = (old.to_owned(), None);
            let (outcome, _) = in_use(OldFile::Holds(e.to_string()));
            return Ok((outcome, Some(Kept { file, held })));
        }
        // it was stopped between the mark and the word for it in the new store
        Err(e) if there == Folder::Copy && matches!(version, Ok(version) if version >= MARK) => {
            return Err(Refused::AfterTheChange(Box::new(e)))
        }
        Err(e) => return Err(e),
    };
    // once more, now that nobody else is at it: somebody may have moved it in between
    let there = folder(&new)?;
    if marked {
        return moved_before(held, new, there, how, tell);
    }
    if there == Folder::Store {
        return Err(Refused::Unclear(
            "the old store was not moved, and beside it is a store that is in use, or no copy of it: was an old file put back?",
        ));
    }
    let asks = !how.again && !how.rehearse;
    if let Some(what) = said_in(&difference_of(old)).filter(|_| asks) {
        return Err(Refused::DiffersAsBefore(what));
    }
    let (mut seen, given) = held_look(&held, &new, there == Folder::Copy)?;
    let had = said_in(&full_of(old)).and_then(|had| had.parse::<u64>().ok());
    if had.is_some_and(|had| asks && seen.free.is_none_or(|free| free < had + MORE_ROOM)) {
        seen.stops.push(Stop::NoRoom);
        return Err(Refused::Stops(Box::new(seen)));
    }
    let forget_why = || {
        for file in [difference_of(old), full_of(old)] {
            _ = std::fs::remove_file(file);
        }
    };
    tell_what_stays(&seen);
    match fill(&held, &new, how, &given, tell) {
        Ok(all) if how.rehearse => {
            forget_why();
            let mut wiped = wipe(&new)?;
            if let Err(e) = held.wipe_beside() {
                tracing::warn!(error = %e, "what stands beside the old store could not be written over");
                wiped = false;
            }
            let rehearsed = Outcome::Rehearsed {
                look: Box::new(seen),
                statements: all.statements.len() as u64,
                rows: all.lines,
                without: all.left_out,
                wiped_for_good: wiped,
            };
            Ok((rehearsed, None))
        }
        Ok(all) => {
            forget_why();
            point("before the mark");
            if let Err(e) = held.mark(all.counted) {
                let e = not_marked(&held, &new, e)?;
                if matches!(e, Refused::Full) {
                    note_full(old, &seen);
                }
                return Err(e);
            }
            point("after the mark");
            finish(held, new, tell, Next::Keep)
        }
        // the copy is as far as it is, and the next call goes on
        Err(Refused::Stopped) => Err(Refused::Stopped),
        Err(e) => {
            // whatever it was, the old store goes on, and no text stays beside it
            wipe(&new)?;
            match e {
                Refused::Differs(..) => say_in(&difference_of(old), &e),
                Refused::Full => note_full(old, &seen),
                _ => {}
            }
            Err(e)
        }
    }
}

/// Into the log, by names of tables and by numbers: what is in the old file and goes with it.
fn tell_what_stays(seen: &Look) {
    for (table, class, rows) in seen.tables.iter().filter(|t| t.2 > 0) {
        if let Class::Left(why) = class {
            tracing::info!(table, rows, why, "not carried over from the old store");
        }
    }
    for (table, what, rows) in &seen.no_place {
        tracing::warn!(table, rows, what, "not carried over from the old store");
    }
    for (table, rows) in &seen.others {
        tracing::warn!(
            table,
            rows,
            "a table that is not Persist's stays in the old file"
        );
    }
}

/// Do all of a move but the change, and leave nothing of it: what the move of this store would come to. Nobody else can use the store meanwhile.
///
/// # Errors
/// What would stop the move.
pub fn rehearse(
    old: &Path,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Outcome, Refused> {
    let how = How {
        rehearse: true,
        ..How::default()
    };
    move_it(old, &how, tell).map(|(outcome, _)| outcome)
}

/// [`move_it`] for a test outside of this crate. The old file is let go, so the next call is the next start.
///
/// # Errors
/// As [`move_it`].
#[cfg(feature = "ceg-under-test")]
pub fn move_store(
    old: &Path,
    how: &How,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Outcome, Refused> {
    move_it(old, how, tell).map(|(outcome, _)| outcome)
}

/// The disk became full. The next call does not fill it again before more is free, where it was the move that needed more than was reckoned. With far more free than it
/// needs it was somebody else, and nothing is to be learned from it.
fn note_full(old: &Path, seen: &Look) {
    if let Some(free) = seen.free.filter(|free| *free < seen.need.saturating_mul(3)) {
        say_in(&full_of(old), &free);
    }
}

/// The mark could not be written, or so SQLite says: it can be in the file all the same, and then the change was made. It can also stand in the write-ahead file, where the
/// next open finds it: zeros go over that before anything else is believed.
fn not_marked(held: &Old, new: &Path, e: Refused) -> Result<Refused, Refused> {
    let is_not = || held.cut_wal().is_ok() && held.is_marked().is_ok_and(|marked| !marked);
    if matches!(e, Refused::AfterTheChange(_)) || !is_not() {
        return Ok(match e {
            Refused::AfterTheChange(_) => e,
            e => Refused::AfterTheChange(Box::new(e)),
        });
    }
    wipe(new)?;
    Ok(match e {
        Refused::Sqlite(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => {
            Refused::Full
        }
        e => e,
    })
}

/// The old store has the mark, from a start before. **Whatever goes out of it goes for good, so all of the new store is read first**, where something is still to go.
fn moved_before(
    held: Old,
    new: PathBuf,
    there: Folder,
    how: &How,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Came, Refused> {
    if there == Folder::Nothing {
        return Err(Refused::Unclear(
            "the old store says that it was moved, and there is no new one",
        ));
    }
    if held.is_emptied()? {
        return finish(held, new, tell, Next::Empty);
    }
    if there == Folder::Store && held.is_kept()? {
        let why = "something of it was lost when an earlier start looked";
        return finish(held, new, tell, Next::Holds(why.into()));
    }
    // it stopped between the mark and the word for it in the new store, which nobody has used then
    let never_used = there == Folder::Copy;
    // Once something has gone out of the old file, all of the new store had been read before. From then on an open says enough, and a host that is stopped at each start
    // comes further each time
    let is_whole = held.is_whole()?;
    let to_look_at = ToLookAt {
        counted: never_used.then(|| held.counted()).transpose()?,
        moved: match is_whole {
            true => held.statements()?.iter().map(|k| k.statement).collect(),
            false => vec![],
        },
        all: is_whole,
    };
    if is_whole {
        let _ = tell(At::Looking);
    }
    let wrong = match copy::what_is_wrong(&new, &to_look_at) {
        Ok(wrong) => wrong,
        // these say nothing of the store
        Err(e @ (ceg_store::Error::Full | ceg_store::Error::Locked)) if never_used => {
            return Err(Refused::AfterTheChange(Box::new(e.into())))
        }
        Err(e) => Some(format!("it could not be looked at: {e}")),
    };
    let Some(wrong) = wrong else {
        // where nobody has used it yet, this is its first start
        let first = never_used && is_whole;
        return finish(
            held,
            new,
            tell,
            if first { Next::Keep } else { Next::Empty },
        );
    };
    if never_used && is_whole {
        tracing::warn!(wrong, "the new store is not whole. It is made anew from the old one, which has all of it still");
        let made = made_anew(&held, &new, how, tell);
        made.map_err(|e| Refused::AfterTheChange(Box::new(e)))?;
        return finish(held, new, tell, Next::Keep);
    }
    if is_whole {
        if let Err(e) = held.keep() {
            tracing::warn!(error = %e, "it could not be written down that the old file is to stay");
        }
        match taken_back(&held, &new) {
            Ok(0) => {}
            Ok(n) => tracing::warn!(n, "statements and bytes that the new store had lost were taken from the old one again"),
            Err(e) => tracing::error!(error = %e, "what the new store has lost could not be taken from the old one"),
        }
    }
    finish(held, new, tell, Next::Holds(wrong))
}

/// What the new store was given and has no more, or does not read, is put there again: statements and bytes, for these are what their names say. How many.
///
/// **Nothing that was erased comes back by it**: the first erasure of something that is in the old file empties that file before, and it is whole. A record of this device
/// is not taken back, for it may have changed since, and nobody can say.
fn taken_back(held: &Old, new: &Path) -> Result<u64, Refused> {
    let copy = Copy::open_as_it_is(new)?;
    let mut n = 0;
    for k in held.statements()? {
        if !copy.is_whole(&k.statement)? {
            if let Ok(m) = read(held, &k)? {
                n += u64::from(copy.take_back(&m)?);
            }
        }
    }
    for table in tables().filter(|t| t.piece.is_some()) {
        held.lines(table, &Given::default(), &mut |_, becomes| {
            if let Ok((_, Some(piece))) = becomes {
                n += u64::from(copy.take_bytes_back(&piece)?);
            }
            Ok(())
        })?;
    }
    copy.close()?;
    Ok(n)
}

/// A copy again behind the mark, for the first was lost before anybody used it.
fn made_anew(
    held: &Old,
    new: &Path,
    how: &How,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<(), Refused> {
    let (_, given) = held_look(held, new, true)?;
    // whatever becomes of this, the folder goes on saying that it is a copy, and the next call does it again. What is damaged was left out at the first one too
    let how = How {
        without_damaged: true,
        ..how.clone()
    };
    let made = fill(held, new, &how, &given, tell)?;
    held.mark(made.counted)
}

/// The tables of facts, as the parts of the new store read them.
pub(super) fn tables() -> impl Iterator<Item = &'static Table> {
    moved::TABLES.into_iter().flatten()
}

/// The count again, now that nobody else has the file, and what the tables need beside their lines.
fn held_look(held: &Old, new: &Path, goes_on: bool) -> Result<(Look, Given), Refused> {
    let mut seen = held.look()?;
    // whoever calls this knows
    seen.stops.retain(|s| !matches!(s, Stop::Moved));
    #[cfg(feature = "ceg-under-test")]
    if let Some(free) = copy::free_on_a_test_disk(new) {
        seen.free = Some(free);
        seen.stops.retain(|s| !matches!(s, Stop::NoRoom));
        if free < seen.need {
            seen.stops.push(Stop::NoRoom);
        }
    }
    #[cfg(not(feature = "ceg-under-test"))]
    let _ = new;
    let mut given = Given::default();
    let asks = |name: &str| tables().any(|t| t.needs_the_master && t.name == name);
    let asks = seen.tables.iter().find(|(t, _, rows)| *rows > 0 && asks(t));
    if let Some(&(table, _, rows)) = asks {
        // one that never had a master has one from now on, as by the first use of one
        let master = match held.master() {
            Ok(None) => held.make_master().map(|()| held.master())?,
            master => master,
        };
        match master {
            Ok(Some(master)) => given.master = Some(master),
            Ok(None) => unreachable!("it was made"),
            Err(why) => seen.stops.push(Stop::NoMaster(table, rows, why)),
        }
    }
    if goes_on {
        // a part of the copy has its room already. A disk that is too full for the rest says so later
        seen.stops.retain(|s| !matches!(s, Stop::NoRoom));
    }
    if !seen.stops.is_empty() {
        return Err(Refused::Stops(Box::new(seen)));
    }
    let said = held.says_of_its_file()?;
    if said != "ok" {
        return Err(Refused::FileDamaged(said));
    }
    Ok((seen, given))
}

/// What the old store has, read once from end to end.
pub(super) struct All {
    /// The statements that are whole.
    statements: Vec<Known>,
    /// How many lines of the tables of facts are whole.
    lines: u64,
    /// The damaged ones of both, which are left out.
    left_out: Vec<Broken>,
    /// How much the new store had when all was compared.
    counted: u64,
}

/// Read all. An error with every damaged row where a table has too many of them.
pub(super) fn whole(held: &Old, how: &How, given: &Given) -> Result<All, Refused> {
    let (mut statements, mut lines) = (vec![], 0);
    // of each table: what is damaged, and how many are whole
    let mut left_out: Vec<Broken> = vec![];
    let mut too_many = false;
    let mut count = |broken: Vec<Broken>, whole: u64| {
        let all = broken.len() as u64 + whole;
        too_many |= broken.len() > FEW && broken.len() as u64 * 100 > all;
        left_out.extend(broken);
    };
    let beside = held.that_do_not_read()?;
    let mut broken = vec![];
    for k in held.statements()? {
        match read(held, &k)? {
            Ok(_) if beside.contains(&k.statement) => broken.push(Broken {
                table: STATEMENTS,
                key: hex::encode(k.statement),
                kind: Kind::Row,
            }),
            Ok(_) => statements.push(k),
            Err(b) => broken.push(b),
        }
    }
    count(broken, statements.len() as u64);
    for table in tables() {
        let (mut broken, mut whole) = (vec![], 0);
        held.lines(table, given, &mut |key, becomes| {
            match becomes {
                Ok(_) => whole += 1,
                Err(why) => broken.push(Broken {
                    table: table.name,
                    key,
                    kind: match why {
                        NotMoved::Column(_) => Kind::Unreadable,
                        NotMoved::Bytes => Kind::Bytes,
                    },
                }),
            }
            Ok(())
        })?;
        lines += whole;
        count(broken, whole);
    }
    if too_many && !how.without_damaged {
        return Err(Refused::Damaged(left_out));
    }
    Ok(All {
        statements,
        lines,
        left_out,
        counted: 0,
    })
}

/// Make the copy, or the rest of it, and compare all of it.
fn fill(
    held: &Old,
    new: &Path,
    how: &How,
    given: &Given,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<All, Refused> {
    let mut all = whole(held, how, given)?;
    let at = crate::host::clock::now();
    let left: Vec<LeftAtMove> = all
        .left_out
        .iter()
        .map(|b| LeftAtMove {
            table: b.table.to_owned(),
            key: b.key.clone(),
            kind: b.kind.name().to_owned(),
            at,
        })
        .collect();
    // once more, right before something is wiped
    let goes_on = match folder(new)? {
        Folder::Copy => true,
        Folder::Nothing => {
            // a power cut can have brought back files of a copy that was wiped
            wipe(new)?;
            false
        }
        Folder::Store => {
            return Err(Refused::Unclear(
                "somebody has begun a store in the folder of the new one",
            ))
        }
    };
    let mut make = || -> Result<u64, Refused> {
        let copy = Copy::open(new)?;
        copy_rest(held, &copy, &all, &left, given, tell)?;
        // the old file keeps all of it until the next start, and every start says it of such a volume
        if !copy.keeps_syncs() {
            tracing::warn!("the volume does not keep what is synced to it: a power cut can take what was written last");
        }
        copy.leave_out(&left)?;
        copy.close()?;
        point("");
        // The questions first: what an open for them would write is seen by the comparison, which is behind everything
        #[cfg(any(test, feature = "ceg-under-test"))]
        the_same(held, new, &all.left_out, tell)?;
        point("");
        compare(held, new, &all, &left, given, tell)
    };
    let counted = match make() {
        Err(e @ (Refused::Full | Refused::InUse | Refused::Stopped)) => return Err(e),
        // What was there is of another state of the old store, or damaged. It is no truth yet, so all is made anew
        Err(_) if goes_on => {
            copy::wipe_to_begin(new)?;
            point("it is made anew");
            make()?
        }
        made => made?,
    };
    all.counted = counted;
    Ok(all)
}

/// How many of these statements the copy has: the first so many, and no more. `Differs`: it is of another state of the old store.
fn how_many(copy: &Copy, all: &[Known]) -> Result<usize, Refused> {
    let there = copy.counts()?;
    let done = usize::try_from(there.statements).unwrap_or(usize::MAX);
    let fits = there.erased == 0
        && done <= all.len()
        && match done.checked_sub(1) {
            None => true,
            Some(last) => copy.newest()? == Some(all[last].first_held),
        };
    for k in all.iter().take(if fits { done } else { 0 }) {
        if copy.held(&k.statement)? != Some(k.first_held) {
            return Err(Refused::Differs("held", hex::encode(k.statement)));
        }
    }
    if fits {
        Ok(done)
    } else {
        Err(Refused::Differs("the count", String::new()))
    }
}

/// Put what the copy does not have yet. `Differs`: it is of another state of the old store.
fn copy_rest(
    held: &Old,
    copy: &Copy,
    all: &All,
    left: &[LeftAtMove],
    given: &Given,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<(), Refused> {
    // the disk can have more damage than at the call before
    if !copy.left_out(left, false)? {
        return Err(Refused::Differs("what was left out", String::new()));
    }
    let mut told = |at| match tell(at) {
        ControlFlow::Break(()) => Err(Refused::Stopped),
        ControlFlow::Continue(()) => Ok(()),
    };
    let statements = all.statements.len() as u64;
    let mut done = how_many(copy, &all.statements)?;
    for part in all.statements[done..].chunks(BATCH) {
        let batch: Vec<Moved> = part
            .iter()
            .map(|k| read_whole(held, k))
            .collect::<Result<_, _>>()?;
        copy.put(&batch)?;
        point("");
        done += part.len();
        told(At::Statements(done as u64, statements))?;
    }
    let (mut batch, mut size, mut lines) = (vec![], 0, 0);
    let mut put = |batch: &mut Vec<Fact>, lines| {
        if !copy.put_facts(batch)? {
            return Err(Refused::Differs("a fact", "one of its keys".into()));
        }
        point("");
        batch.clear();
        told(At::Facts(lines, all.lines))
    };
    for table in tables() {
        held.lines(table, given, &mut |_, becomes| {
            // a line that does not read is one that the host goes on without: all were looked at
            let Ok((facts, piece)) = becomes else {
                return Ok(());
            };
            if let Some(piece) = piece {
                copy.put_bytes(&piece)?;
                point("");
            }
            lines += 1;
            size += facts.iter().map(|f| f.value.len()).sum::<usize>();
            batch.extend(facts);
            if batch.len() < FACTS && size < BYTES {
                return Ok(());
            }
            size = 0;
            put(&mut batch, lines)
        })?;
    }
    if batch.is_empty() {
        Ok(())
    } else {
        put(&mut batch, lines)
    }
}

/// A statement that was whole when all were looked at.
fn read_whole(held: &Old, k: &Known) -> Result<Moved, Refused> {
    read(held, k)?.map_err(|b| Refused::Damaged(vec![b]))
}

/// A statement of the old store, whose bytes have to be those of its id.
fn read(held: &Old, k: &Known) -> Result<Result<Moved, Broken>, Refused> {
    let broken = |kind| {
        Ok(Err(Broken {
            table: STATEMENTS,
            key: hex::encode(k.statement),
            kind,
        }))
    };
    let m = match held.with_bytes(k) {
        Ok(m) => m,
        Err(rusqlite::Error::InvalidColumnType(..)) => return broken(Kind::Unreadable),
        Err(e) => return Err(e.into()),
    };
    if statement_id_of(&m.bytes) != Some(k.statement) {
        return broken(Kind::Bytes);
    }
    let row_fits = match crate::ask::rows::decode_statement(&m.bytes) {
        Ok(row) => row.row_id.0 == k.row,
        // a signed object is no row. Its id was looked at when it was held
        Err(_) => true,
    };
    if row_fits {
        Ok(Ok(m))
    } else {
        broken(Kind::Row)
    }
}

/// Every line both ways, on the new store opened anew. How much it has ([`copy::Counts::number`]).
pub(super) fn compare(
    held: &Old,
    new: &Path,
    all: &All,
    left: &[LeftAtMove],
    given: &Given,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<u64, Refused> {
    let copy = Copy::open(new)?;
    let statements = all.statements.len() as u64;
    let (mut done, whole) = (0_u64, statements + all.lines);
    let mut one_more = || {
        done += 1;
        if (done.is_multiple_of(4096) || done == whole)
            && tell(At::Compared(done, whole)).is_break()
        {
            return Err(Refused::Stopped);
        }
        Ok(())
    };
    for k in &all.statements {
        if !copy.has(&read_whole(held, k)?)? {
            return Err(Refused::Differs("statement", hex::encode(k.statement)));
        }
        one_more()?;
    }
    let (mut facts, mut pieces) = (BTreeMap::<Space, HashSet<Name>>::new(), HashSet::new());
    for table in tables() {
        held.lines(table, given, &mut |key, becomes| {
            let Ok((of_it, piece)) = becomes else {
                return Ok(());
            };
            let differs = |what| Err(Refused::Differs(what, format!("{} {key}", table.name)));
            for f in &of_it {
                if !copy.has_fact(f)? {
                    return differs("a fact");
                }
                facts.entry(f.space).or_default().insert(name_of(&f.key));
            }
            if let Some(piece) = piece {
                if !copy.has_bytes(&piece)? {
                    return differs("the bytes");
                }
                pieces.insert(piece.hash);
            }
            one_more()
        })?;
    }
    // and nothing that the old store does not have
    let there = copy.counts()?;
    if (there.statements, there.erased) != (statements, 0) {
        return Err(Refused::Differs("the count of", "statements".into()));
    }
    let places = |k: &&Known| k.place != k.first_held;
    let places = all.statements.iter().filter(places).count() as u64;
    let mut expected: BTreeMap<Space, u64> = facts
        .into_iter()
        .map(|(space, names)| (space, names.len() as u64))
        .collect();
    for (space, n) in [(PLACES, places), (LEFT, left.len() as u64)] {
        // a part that wrote into one of the two would be a mistake, and shows in the sum
        *expected.entry(space).or_default() += n;
    }
    expected.retain(|_, n| *n > 0);
    let spaces = there.facts.keys().chain(expected.keys());
    for space in spaces {
        let (has, wants) = (there.facts.get(space), expected.get(space));
        if has != wants {
            let (name, n) = (copy::name_of(*space), |n: Option<&u64>| *n.unwrap_or(&0));
            let of = format!(
                "facts in {name}: {} there, {} in the old one",
                n(has),
                n(wants)
            );
            return Err(Refused::Differs("the count of", of));
        }
    }
    if there.pieces != pieces.len() as u64 {
        return Err(Refused::Differs("the count of", "bytes".into()));
    }
    if !copy.left_out(left, true)? {
        return Err(Refused::Differs("the names of", "what was left out".into()));
    }
    copy.close()?;
    point("");
    Ok(there.number())
}

/// What a fact is counted by: half of a hash of its key. Two lines can give the same fact, and a store can have a million of them.
type Name = [u8; 16];

fn name_of(key: &[u8]) -> Name {
    let hash: Id = Sha256::digest(key).into();
    std::array::from_fn(|n| hash[n])
}

/// What becomes of the old file now.
enum Next {
    /// It stays as it is, until the next start.
    Keep,
    /// The new store was found whole. What was moved goes out of the old file.
    Empty,
    /// The new store is not whole, for this reason. So nothing goes out of the old file, which may have what is lost in the new one.
    Holds(String),
}

/// The change was made: say so in the new store, and do with the old file what is to be done now.
fn finish(
    held: Old,
    new: PathBuf,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
    next: Next,
) -> Result<Came, Refused> {
    let say_so = || -> Result<(), Refused> {
        if copy::says(&new)? != Says::Nothing {
            copy::use_it(&new)?;
        }
        Ok(())
    };
    // on a full disk the old file is emptied first, which makes room. The mark in it says enough until then
    let said = say_so();
    let later = matches!(said, Err(Refused::Full)) && !matches!(next, Next::Holds(_));
    if !later {
        said.map_err(|e| Refused::AfterTheChange(Box::new(e)))?;
    }
    point("it is told");
    let keep = |held: Old| {
        Some(Kept {
            file: held.file().to_owned(),
            held: Some(held),
        })
    };
    let (old, kept) = match if later { Next::Empty } else { next } {
        Next::Keep => (OldFile::Whole, keep(held)),
        Next::Holds(wrong) => {
            tracing::error!(
                wrong,
                "the new store is not whole, so the old file stays as it is: it may have what is lost"
            );
            let why = format!("the new store is not whole: {wrong}");
            (OldFile::Holds(why), keep(held))
        }
        Next::Empty => {
            if !held.is_emptied()? {
                let _ = tell(At::Emptying);
            }
            match empty_it(&held) {
                Ok(()) => (OldFile::Empty, None),
                Err(e) => {
                    tracing::error!(error = %e, "the old store still holds texts: it could not be emptied");
                    (OldFile::Holds(e.to_string()), keep(held))
                }
            }
        }
    };
    if later {
        say_so().map_err(|e| Refused::AfterTheChange(Box::new(e)))?;
    }
    Ok((Outcome::New { folder: new, old }, kept))
}

/// Take all that was moved out of the old file, and give its room back.
fn empty_it(held: &Old) -> Result<(), Refused> {
    held.wipe_beside()?;
    if !held.is_emptied()? {
        held.empty(&mut || point("emptying"))?;
    }
    // no text is in it any more, so this is only about room
    match held.shrink() {
        Err(e) => {
            tracing::warn!(error = %e, "the old file was emptied and could not be made shorter");
        }
        Ok(false) => {
            tracing::warn!(
                "the old file keeps its length, for much that is not Persist's is in it"
            );
        }
        Ok(true) => {}
    }
    point("the old file is as short as it gets");
    Ok(())
}

/// **Before the old store at `old` is opened for use**: a copy that is not in use goes, with every text in it. An error where the store was moved, or where
/// a move is running. Also where no file is there any more, or one that was put back: an open would make an empty store, or go on with a state of long ago, beside the
/// one that is in use.
///
/// # Errors
/// The old store must not be used, or the copy could not be wiped.
pub fn before_it_is_used(old: &Path) -> Result<(), Refused> {
    let moved = || {
        Err(Refused::Unclear(
            "it was moved, or is being moved. Call the move again, and open what it says",
        ))
    };
    let old = &*itself(old);
    let new = folder_of(old);
    match folder(&new)? {
        Folder::Nothing => return Ok(()),
        Folder::Store => return moved(),
        // the copy is all there is
        Folder::Copy if !is_there(old)? => return moved(),
        Folder::Copy => {}
    }
    point("nobody holds it yet");
    let held = Old::take(old)?;
    // once more, now that nobody else is at it
    if held.is_marked()? || folder(&new)? == Folder::Store {
        return moved();
    }
    wipe(&new)?;
    Ok(())
}

/// **Behind the open of the old store**: a move that began and was stopped between [`before_it_is_used`] and the open has left a copy. Whoever has the file open now
/// keeps every move out, so this is the last one.
///
/// # Errors
/// There is one. The next open takes it away.
pub(crate) fn nobody_came_between(old: &Path) -> Result<(), Refused> {
    match folder(&folder_of(old))? {
        Folder::Nothing => Ok(()),
        _ => Err(Refused::Unclear(
            "a move of it began meanwhile. Open it again",
        )),
    }
}

/// The file of SQLite that the store in this folder was, or is to be, moved from: the one beside it with the folder's name without its end. `None`: no older store
/// has a folder of this name.
pub(crate) fn older_of(folder: &Path) -> Option<PathBuf> {
    let name = folder.file_name()?.to_str()?.strip_suffix(END)?;
    (!name.is_empty()).then(|| folder.with_file_name(name))
}

/// Wipe a copy. Whether that is for good.
fn wipe(new: &Path) -> Result<bool, Refused> {
    let safe = copy::wipe(new)?;
    if !safe {
        tracing::warn!(
            "this volume does not keep syncs: a power cut can bring back a wiped copy of the store"
        );
    }
    Ok(safe)
}

/// A place where a test can end the process (`CIRIS_MOVE_DIES_AT=<n>` ends it at the n-th, or at the one of this name), or look.
#[cfg(feature = "ceg-under-test")]
pub(super) fn point(name: &'static str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static AT: AtomicU64 = AtomicU64::new(0);
    let n = AT.fetch_add(1, Ordering::Relaxed) + 1;
    let dies = std::env::var("CIRIS_MOVE_DIES_AT").ok();
    if dies.is_some_and(|at| at == name || at.parse() == Ok(n)) {
        std::process::abort();
    }
    LOOKS.with_borrow_mut(|look| {
        if let Some(look) = look {
            look(name);
        }
    });
}
#[cfg(not(feature = "ceg-under-test"))]
pub(super) fn point(_: &'static str) {}

#[cfg(feature = "ceg-under-test")]
type Looks = Box<dyn FnMut(&'static str)>;
#[cfg(feature = "ceg-under-test")]
thread_local!(static LOOKS: std::cell::RefCell<Option<Looks>> = const { std::cell::RefCell::new(None) });

/// **Tests only**: from now on this is called at each place of a move on this thread, with its name.
#[cfg(feature = "ceg-under-test")]
pub fn at_each_point(look: impl FnMut(&'static str) + 'static) {
    LOOKS.with_borrow_mut(|l| *l = Some(Box::new(look)));
}
