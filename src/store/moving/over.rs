//! **Move an SQLite store into the CEG store**, one way, going on where it was stopped (`design/ceg-store/step4/MOVE.md`).
//!
//! The host calls [`move_store`] at its start, before it opens an engine, and opens what the answer says. The old store is in use until one
//! commit writes the mark into it. All is compared before that. The new store is in the folder [`folder_of`] beside the old file.
//!
//! **So far it moves statements only.** A store with a row in any other table that has to be moved is refused ([`Stop::NotBuilt`]).
use std::collections::BTreeSet;
use std::fmt;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use super::look::{look, Look, Stop, Uses};
use super::old::{Known, Old};
use super::tables::Class;
use crate::federation::edition2::receipts::statement_id_of;
use crate::store::ceg::copy::{
    self, has_something, is_marked, Copy, LeftAtMove, Moved, LEFT, PLACES,
};

/// So many statements are one batch.
const BATCH: usize = 256;

/// How the host wants it.
#[derive(Clone, Debug, Default)]
pub struct How {
    /// What it says of the tables that stay in the old file.
    pub uses: Uses,
    /// Do all but the change, then wipe the copy: a rehearsal.
    pub rehearse: bool,
    /// **Go on without these damaged rows**: the table and the key, as [`Refused::Damaged`] told them. The new store keeps their names as a known loss.
    /// A row that is whole is never left out, whatever is named here.
    pub without: BTreeSet<(String, String)>,
}

/// A row of the old store that is damaged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    /// Its table.
    pub table: &'static str,
    /// Its key, in hex.
    pub key: String,
    /// What is wrong with it.
    pub kind: Kind,
}

/// What is wrong with a damaged row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The bytes of a statement are not those of its id.
    Bytes,
    /// The bytes of a statement are whole, and the id of the row that is kept beside them is not theirs.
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
            Kind::Row => {
                "the statement counts as not held until somebody offers it again. Its bytes are whole in the old store, so the host can take them from there before"
            }
            Kind::Bytes | Kind::Unreadable => {
                "the statement counts as not held until a peer offers it again. If nobody else has it, it is gone. If it took something away (a withdrawal, a takedown, a revocation), that is there again until then"
            }
        }
    }
}

/// Where the move is. The host is told after each batch, and can stop it there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// So many statements of so many are in the new store.
    Statements(u64, u64),
    /// So many of so many were compared.
    Compared(u64, u64),
    /// The old file is being emptied. It cannot be stopped any more, only be cut off and gone on with.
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
        /// **The old file could not be emptied, and still holds texts.** Why. The next call tries again.
        old_still_holds: Option<String>,
        /// The tables that were left in the old file, with their rows, and that can hold text. **No erasure in the new store reaches them**, and the
        /// host answers for them. They are named at every call as long as they are there.
        left: Vec<(&'static str, u64)>,
    },
    /// A rehearsal went through. The old store is in use, and nothing of the copy is left.
    Rehearsed {
        /// What was looked at before.
        look: Box<Look>,
        /// How many statements were moved and compared.
        statements: u64,
        /// The damaged rows that were left out, as the host had said.
        without: Vec<Broken>,
        /// Whether nothing of the copy can come back, and what stood beside the old file (`-wal`, `-shm`) was written over. False on a volume that does not
        /// keep syncs.
        wiped_for_good: bool,
    },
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
    /// The new store's volume became full. The copy was wiped.
    Full,
    /// **These rows of the old store are damaged**, and the host has not named them: all of them. Nothing was changed. The host can name them
    /// ([`How::without`]) and call again, or stay with the old store.
    Damaged(Vec<Broken>),
    /// The old file itself is damaged, as SQLite says here. No row can be named, so the move cannot go on without one.
    FileDamaged(String),
    /// The new store does not answer as the old one: what was asked, and about what. The copy was wiped.
    Differs(&'static str, String),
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
                write!(f, "it would stop at:")?;
                look.stops.iter().try_for_each(|s| write!(f, " {s};"))
            }
            Self::InUse => f.write_str("another process has the old store open, or is moving it"),
            Self::Stopped => f.write_str("the host stopped it. The next call goes on"),
            Self::Full => {
                f.write_str("the disk is full. The copy was taken away and the old store is in use")
            }
            Self::Damaged(rows) => {
                write!(f, "the old store stays in use as it is, for it has damaged rows:")?;
                rows.iter().try_for_each(|b| write!(f, " {} {} ({});", b.table, b.key, b.kind.name()))
            }
            Self::FileDamaged(why) => {
                write!(f, "the old store's file is damaged. It stays in use as it is: {why}")
            }
            Self::Differs(what, about) => {
                write!(f, "the new store answers {what} otherwise about {about}. The old store stays in use")
            }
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

/// The folder of the new store, beside the old file.
#[must_use]
pub fn folder_of(old: &Path) -> PathBuf {
    let mut name = old.as_os_str().to_owned();
    name.push(".ceg");
    name.into()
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
    if is_marked(folder) {
        return Ok(Folder::Copy);
    }
    Ok(if has_something(folder)? {
        Folder::Store
    } else {
        Folder::Nothing
    })
}

/// **Move the store at `old`**, or go on with a move, or say that it was moved. It blocks; `tell` hears of each batch.
///
/// # Errors
/// [`Refused`]. After every one but `Unclear` and `AfterTheChange` the old store is in use, and nothing was deleted from it.
pub fn move_store(
    old: &Path,
    how: &How,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Outcome, Refused> {
    let new = folder_of(old);
    let there = folder(&new)?;
    if !old.is_file() {
        return match there {
            Folder::Nothing => Ok(Outcome::Fresh),
            Folder::Store => Ok(Outcome::New {
                folder: new,
                old_still_holds: None,
                left: vec![],
            }),
            // the change was made if the copy says so: a power cut can bring its mark back
            Folder::Copy if Copy::open_as_it_is(&new)?.is_in_use()? => finish(None, new, how, tell),
            Folder::Copy => Err(Refused::Unclear(
                "the old store is gone, and the new one was not moved to its end",
            )),
        };
    }
    // nothing that can be seen without the lock is believed later, but this needs none and writes nothing
    let seen = look(old, &how.uses);
    if let Ok(seen) = &seen {
        let old_one = |s: &Stop| matches!(s, Stop::Version(_));
        // an older store is brought to V320 by its own open first, as at every start
        if seen.stops.iter().any(old_one) {
            return Err(Refused::Stops(Box::new(seen.clone())));
        }
    }
    let held = Old::take(old)?;
    if held.is_marked()? {
        return match there {
            Folder::Nothing => Err(Refused::Unclear(
                "the old store says that it was moved, and there is no new one",
            )),
            Folder::Copy | Folder::Store => finish(Some(held), new, how, tell),
        };
    }
    match there {
        Folder::Store => {
            return Err(Refused::Unclear(
                "the old store was not moved, and beside it is a store that is no copy of it",
            ))
        }
        Folder::Copy if says_in_use(&new) => return Err(Refused::Unclear(PUT_BACK)),
        _ => {}
    }
    let seen = held_look(&held, &new, how, there == Folder::Copy)?;
    match fill(&held, &new, &how.without, tell) {
        Ok((statements, without)) if how.rehearse => {
            let mut wiped = wipe(&new)?;
            if let Err(e) = held.wipe_beside() {
                tracing::warn!(error = %e, "what stands beside the old store could not be written over");
                wiped = false;
            }
            Ok(Outcome::Rehearsed {
                look: Box::new(seen),
                statements,
                without,
                wiped_for_good: wiped,
            })
        }
        Ok(_) => {
            point("before the mark");
            held.mark()?;
            point("after the mark");
            finish(Some(held), new, how, tell)
        }
        // the copy is as far as it is, and the next call goes on
        Err(Refused::Stopped) => Err(Refused::Stopped),
        Err(e) => {
            // whatever it was, the old store goes on, and no text stays beside it
            wipe(&new)?;
            Err(e)
        }
    }
}

const PUT_BACK: &str =
    "the old store was not moved, and the new one says that it is in use: was an old file put back?";

/// Whether a folder with the mark of a copy says that it is in use. One that does not open is no store in use: a copy that was wiped in part.
fn says_in_use(new: &Path) -> bool {
    Copy::open_as_it_is(new)
        .and_then(|c| c.is_in_use())
        .unwrap_or(false)
}

/// [`move_store`] for a host in async code. It runs among the blocking work, and `tell` is called there. If this future is dropped the move goes on to its
/// end; `tell` is the way to stop it.
///
/// # Errors
/// As [`move_store`].
pub async fn move_store_async(
    old: PathBuf,
    how: How,
    mut tell: impl FnMut(At) -> ControlFlow<()> + Send + 'static,
) -> Result<Outcome, Refused> {
    crate::host::rt::dispatch_blocking(move || move_store(&old, &how, &mut tell)).await
}

/// The count again, now that nobody else has the file.
fn held_look(held: &Old, new: &Path, how: &How, goes_on: bool) -> Result<Look, Refused> {
    let mut seen = held.look(&how.uses)?;
    #[cfg(feature = "ceg-under-test")]
    if let Some(free) = copy::free_on_a_test_disk(new) {
        seen.free = Some(free);
        seen.stops
            .retain(|s| !matches!(s, Stop::NoRoom | Stop::RoomUnknown));
        if free < seen.need {
            seen.stops.push(Stop::NoRoom);
        }
    }
    #[cfg(not(feature = "ceg-under-test"))]
    let _ = new;
    for (table, class, rows) in &seen.tables {
        if *class == Class::Facts && *rows > 0 {
            seen.stops.push(Stop::NotBuilt(table, *rows));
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
    Ok(seen)
}

/// The statements that are whole, and the damaged ones that the host goes on without. An error with every damaged one that it did not name.
fn whole(
    held: &Old,
    without: &BTreeSet<(String, String)>,
) -> Result<(Vec<Known>, Vec<Broken>), Refused> {
    let (mut all, mut left_out, mut not_named) = (vec![], vec![], vec![]);
    for k in held.statements()? {
        match read(held, &k)? {
            Ok(_) => all.push(k),
            Err(b) if without.contains(&(b.table.to_owned(), b.key.clone())) => left_out.push(b),
            Err(b) => not_named.push(b),
        }
    }
    if not_named.is_empty() {
        Ok((all, left_out))
    } else {
        Err(Refused::Damaged(not_named))
    }
}

/// Make the copy, or the rest of it, and compare all of it. How many statements it has, and what was left out.
fn fill(
    held: &Old,
    new: &Path,
    without: &BTreeSet<(String, String)>,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<(u64, Vec<Broken>), Refused> {
    let (all, without) = whole(held, without)?;
    let at = crate::host::clock::now();
    let left: Vec<LeftAtMove> = without
        .iter()
        .map(|b| LeftAtMove {
            table: b.table.to_owned(),
            key: b.key.clone(),
            kind: b.kind.name().to_owned(),
            at,
        })
        .collect();
    let copy = match go_on(new, &all, &left) {
        Ok((copy, done)) => {
            copy_rest(held, &copy, &all, done, tell)?;
            copy
        }
        // it is of another state of the old store, or damaged. It is no truth yet, so it is made anew
        Err(Refused::Full) => return Err(Refused::Full),
        Err(Refused::InUse) => return Err(Refused::InUse),
        Err(_) => {
            wipe(new)?;
            let copy = Copy::open(new)?;
            copy_rest(held, &copy, &all, 0, tell)?;
            copy
        }
    };
    copy.leave_out(&left)?;
    copy.close()?;
    point("");
    compare(held, new, &all, &left, tell)?;
    Ok((all.len() as u64, without))
}

/// Open the copy, and find how much of the list it has: the first so many, and no more.
fn go_on(new: &Path, all: &[Known], left: &[LeftAtMove]) -> Result<(Copy, usize), Refused> {
    let copy = Copy::open(new)?;
    // the host can name others than at the call before
    if !copy.left_out(left, false)? {
        return Err(Refused::Differs("what was left out", String::new()));
    }
    let (live, erased, _) = copy.counts()?;
    let done = usize::try_from(live).unwrap_or(usize::MAX);
    let fits = erased == 0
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
        Ok((copy, done))
    } else {
        Err(Refused::Differs("the count", String::new()))
    }
}

fn copy_rest(
    held: &Old,
    copy: &Copy,
    all: &[Known],
    mut done: usize,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<(), Refused> {
    let whole = all.len() as u64;
    for part in all[done..].chunks(BATCH) {
        let batch: Vec<Moved> = part
            .iter()
            .map(|k| read_whole(held, k))
            .collect::<Result<_, _>>()?;
        copy.put(&batch)?;
        point("");
        done += part.len();
        if tell(At::Statements(done as u64, whole)).is_break() {
            return Err(Refused::Stopped);
        }
    }
    Ok(())
}

/// A statement that was whole when all were looked at.
fn read_whole(held: &Old, k: &Known) -> Result<Moved, Refused> {
    read(held, k)?.map_err(|b| Refused::Damaged(vec![b]))
}

/// A statement of the old store, whose bytes have to be those of its id.
fn read(held: &Old, k: &Known) -> Result<Result<Moved, Broken>, Refused> {
    let broken = |kind| {
        Ok(Err(Broken {
            table: "ceg_statements",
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

/// Every line both ways, on the new store opened anew.
fn compare(
    held: &Old,
    new: &Path,
    all: &[Known],
    left: &[LeftAtMove],
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<(), Refused> {
    let copy = Copy::open(new)?;
    let whole = all.len() as u64;
    for (n, k) in all.iter().enumerate() {
        if !copy.has(&read_whole(held, k)?)? {
            return Err(Refused::Differs("statement", hex::encode(k.statement)));
        }
        let n = n as u64 + 1;
        if (n.is_multiple_of(4096) || n == whole) && tell(At::Compared(n, whole)).is_break() {
            return Err(Refused::Stopped);
        }
    }
    // and nothing that the old store does not have
    let (live, erased, facts) = copy.counts()?;
    if (live, erased) != (whole, 0) {
        return Err(Refused::Differs("the count of", "statements".into()));
    }
    let places = all.iter().filter(|k| k.place != k.first_held).count() as u64;
    let expected = [(PLACES, places), (LEFT, left.len() as u64)];
    if facts != expected.into_iter().filter(|(_, n)| *n > 0).collect() {
        return Err(Refused::Differs("the count of", "facts".into()));
    }
    if !copy.left_out(left, true)? {
        return Err(Refused::Differs("the names of", "what was left out".into()));
    }
    copy.close()?;
    point("");
    Ok(())
}

/// The change was made: say so in the new store, and empty the old file.
fn finish(
    held: Option<Old>,
    new: PathBuf,
    how: &How,
    tell: &mut dyn FnMut(At) -> ControlFlow<()>,
) -> Result<Outcome, Refused> {
    let say_so = || -> Result<(), Refused> {
        if is_marked(&new) {
            let copy = Copy::open_as_it_is(&new)?;
            copy.use_it()?;
            copy.close()?;
        }
        Ok(())
    };
    // on a full disk the old file is emptied first, which makes room. The mark in it says enough until then
    let said = say_so();
    let later = matches!(said, Err(Refused::Full)) && held.is_some();
    if !later {
        said.map_err(|e| Refused::AfterTheChange(Box::new(e)))?;
    }
    point("");
    let (mut old_still_holds, mut left) = (None, vec![]);
    if let Some(held) = held {
        let mut empty = || -> Result<(), Refused> {
            held.wipe_beside()?;
            let goes = |(_, class, _): &(_, Class, _)| how.uses.deletes(*class);
            // also later, when the host says that what it kept is to go
            if !held.is_emptied()? || held.left()?.iter().any(goes) {
                let _ = tell(At::Emptying);
                held.empty(&how.uses, &mut || point("emptying"))?;
            }
            left = held.left()?.into_iter().map(|(t, _, n)| (t, n)).collect();
            Ok(())
        };
        if let Err(e) = empty() {
            tracing::error!(error = %e, "the old store still holds texts: it could not be emptied");
            old_still_holds = Some(e.to_string());
        }
        for (table, rows) in &left {
            tracing::warn!(
                table,
                rows,
                "left in the old store, where no erasure of the new one reaches it"
            );
        }
    }
    if later {
        say_so().map_err(|e| Refused::AfterTheChange(Box::new(e)))?;
    }
    Ok(Outcome::New {
        folder: new,
        old_still_holds,
        left,
    })
}

/// **Before the old store at `old` is opened for use**: a copy that is not in use goes, with every text in it. An error where the store was moved, or where
/// a move is running.
///
/// # Errors
/// The old store must not be used, or the copy could not be wiped.
pub fn before_it_is_used(old: &Path) -> Result<(), Refused> {
    let new = folder_of(old);
    if !is_marked(&new) || !old.is_file() {
        return Ok(());
    }
    let held = Old::take(old)?;
    if held.is_marked()? || says_in_use(&new) {
        return Err(Refused::Unclear(
            "it was moved, or is being moved. Call the move again, and open what it says",
        ));
    }
    wipe(&new)?;
    Ok(())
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

/// A place where a test can end the process (`CIRIS_MOVE_DIES_AT=<n>` ends it at the n-th), or look.
#[cfg(feature = "ceg-under-test")]
pub(super) fn point(name: &'static str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static AT: AtomicU64 = AtomicU64::new(0);
    let n = AT.fetch_add(1, Ordering::Relaxed) + 1;
    let dies = std::env::var("CIRIS_MOVE_DIES_AT").ok();
    if dies.and_then(|v| v.parse::<u64>().ok()) == Some(n) {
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
