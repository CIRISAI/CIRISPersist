//! The store: the log, the index over it, and the one thing a caller uses.
//!
//! The log is the truth. Every change goes to the log first, is synced there, and only then is the index told
//! of it. The index is flushed seldom ([`Settings::flush_every`], and at [`Store::close`]): after a power cut
//! it is at an earlier commit, and opening reads the rest from the log.
//!
//! # What may be called from several threads
//!
//! Everything, on one `&Store`: it is `Sync` where its files, index and rule are. There are two locks, always
//! taken in this order: the log's, then the index's.
//!
//! | who | waits for |
//! |---|---|
//! | reads that ask the index alone: [`held`](Store::held), [`voices`](Store::voices), [`namers`](Store::namers), [`under`](Store::under), [`room`](Store::room), [`feed`](Store::feed), [`rows_from`](Store::rows_from), [`waiting`](Store::waiting), [`proof`](Store::proof), [`facts`](Store::facts), [`pieces`](Store::pieces) | a commit being applied to the index, and a flush of it. **Not** the log's sync |
//! | reads that give bytes: [`statement`](Store::statement), [`row`](Store::row), [`read`](Store::read), [`fact`](Store::fact), [`piece_len`](Store::piece_len), [`read_piece`](Store::read_piece), and what counts them | **the whole change under way**: the log's write and sync, and for [`tidy`](Store::tidy) the writing of a whole segment |
//! | changes | each other, and the reads of bytes under way |
//! | [`PieceWriter`]'s own `write` and `sync` | nobody: they work on a file of their own |
//!
//! Reads never wait for each other. So many threads can read while one writes, but whoever wants bytes waits
//! for a sync that has begun. The lower parts make it so, and this is what would have to change there:
//!
//! - `Log::put` and all other changes take `&mut self`, so nobody can read through the same `Log` meanwhile.
//!   The log would have to give out a reader of its own (the open segments and where each ends), which goes on
//!   while a commit is written behind that end. What overwrites or moves (erasing, a replaced fact, tidying)
//!   would still need everybody out for its last step.
//! - `Index::flush` takes `&self` and reads can go on during it, but the store still holds the index's lock
//!   alone for it, so every read waits for the sync of the index.
//! - `Log::tidy` is one call for a whole segment. In steps, as a piece of bytes is written, it would hold the
//!   log only for its two records.
//!
//! No read calls the caller back while a lock is held, so nothing called from a caller's loop can wait for
//! itself. That is why lists are given as a `Vec`, with a limit where they can be long. The [`Rule`] is called
//! with the log held and must not ask the store.
//!
//! # After an error
//!
//! `Error::Invalid` changed nothing. After every other error of a change ask [`Store::is_stopped`]: if what the
//! disk holds is not known any more, the store has stopped, and every change gives `Error::Stopped` until it is
//! opened again. An error does not say that nothing was kept: the commit may be in the log, and opening again
//! shows it. A stopped store still answers reads of what was confirmed. Where the step that failed may be the
//! reason that something cannot be read, it says `Error::Stopped` and not that the thing is damaged.
//!
//! An error of the index stops the store too, also one in a read: the index is thrown away or read from its
//! last flush at the next open.
//!
//! # Damage
//!
//! Bytes are served from the log, checked. A record that does not match its checksum is [`Text::Damaged`] or
//! `Error::Damaged`, never served, and a statement that is damaged is taken again when it is put again. Where
//! log and index differ about an erasure, the one that says "erased" is believed.
//!
//! # Where syncs are not kept
//!
//! Where the files say [`Durability::BestEffort`] an index that was not closed can hold old blocks that look
//! sound. So [`Store::close`] writes down where it ended, in the file `closed`, and an index without that word
//! for exactly this log is deleted before anything reads it, and made again.
use crate::{
    files::{Durability, File, Files},
    index::{Commit, Index, Walk},
    log::{self, Damage, Log, LOOSE, PIECES},
    types::{Id, Position, Rule, Space},
    Error, Result,
};
use std::{
    any::Any,
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
};

mod change;
#[cfg(feature = "mistakes")]
pub mod mistakes;
mod pieces;
mod read;

pub use pieces::PieceWriter;
pub use read::{Text, Voice};

/// The files as the log gets them: the same ones, but where a test plants a mistake.
#[cfg(not(feature = "mistakes"))]
type LogFiles<F> = F;
#[cfg(feature = "mistakes")]
type LogFiles<F> = mistakes::MistakenFiles<F>;

/// The index's file, as the design names it.
const INDEX: &str = "index";
/// Where the store ended when it was closed, on a disk that does not keep syncs.
const CLOSED: &str = "closed";
const CLOSED_MAGIC: [u8; 8] = *b"cegclose";

/// While the log is read into the index, so many statements are one commit of the index, and it is flushed
/// after so many of those.
const AT_ONCE: usize = 1024;
const FLUSH_WALK: u32 = 64;

/// How the store is set.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// How the log is laid out.
    pub log: log::Settings,
    /// The index is flushed after so many changes. More: less is written, and more is read again after a
    /// power cut. 0 is the same as 1.
    pub flush_every: u32,
    /// The mistake a test plants.
    #[cfg(feature = "mistakes")]
    pub mistake: Option<mistakes::Mistake>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            log: log::Settings::default(),
            flush_every: 256,
            #[cfg(feature = "mistakes")]
            mistake: None,
        }
    }
}

/// What opening found and did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opening {
    /// Bytes cut off after the last whole commit: they were never confirmed.
    pub cut: u64,
    /// The index was made again from the whole log: it was gone, damaged, of another rule or of another log.
    pub index_made_again: bool,
    /// What is damaged in the part of the log that was read.
    pub damage: Vec<Damage>,
    /// Files of pieces that were being written or removed, now gone.
    pub loose: usize,
}

/// What only one at a time may change.
struct Writer<F: Files> {
    log: Log<LogFiles<F>>,
    /// Commits the index was told of since it was flushed.
    since: u32,
    /// What the index covered then.
    flushed: (Position, Position),
}

/// The store. See the module's own words for what may be called at the same time.
pub struct Store<F: Files, I, R> {
    files: Arc<F>,
    rule: R,
    settings: Settings,
    log: RwLock<Writer<F>>,
    index: RwLock<I>,
    stopped: AtomicBool,
    /// The pieces that are being written or removed.
    writing: Arc<Mutex<HashSet<Id>>>,
    #[cfg(feature = "mistakes")]
    mistaken: Arc<LogFiles<F>>,
    /// Let go last.
    lock: Option<Box<dyn Any + Send + Sync>>,
}

#[cfg(all(feature = "redb", any(unix, windows)))]
impl<R: Rule> Store<crate::files::SystemFiles, crate::index::RedbIndex<crate::files::SystemFiles>, R> {
    /// Open the store in a folder of this system, which is made if it is not there. `Error::Locked`: it is
    /// open already, here or in another process.
    pub fn open_folder(folder: impl Into<std::path::PathBuf>, rule: R, settings: Settings) -> Result<(Self, Opening)> {
        let folder = folder.into();
        let files = crate::files::SystemFiles::new(&folder)?;
        let lock = files.lock()?;
        let index = || crate::index::RedbIndex::open(crate::files::SystemFiles::new(&folder)?);
        let (mut store, opening) = Self::open(Arc::new(files), index, rule, settings)?;
        store.lock = Some(Box::new(lock));
        Ok((store, opening))
    }
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Open the store on these files, or begin one. Whoever calls this sees to it that nobody else has it
    /// open; [`Store::open_folder`] does that with a lock.
    ///
    /// `index` opens the index. It is called after the store has decided whether the file `index` can be
    /// trusted, so it must not have been opened before.
    pub fn open(
        files: Arc<F>,
        index: impl FnOnce() -> Result<I>,
        rule: R,
        settings: Settings,
    ) -> Result<(Self, Opening)> {
        #[cfg(not(feature = "mistakes"))]
        let log_files = files.clone();
        #[cfg(feature = "mistakes")]
        let log_files = Arc::new(LogFiles::new(files.clone(), settings.mistake));

        distrust(&*files, &log_files, settings.log)?;
        let mut index = index()?;
        let (a, b, version) = index.covers();
        let (log, found) = Log::open(log_files.clone(), settings.log, (a, b))?;
        let mut opening = Opening { cut: found.cut, ..Opening::default() };

        let mut from = (a, b);
        let nothing = <(Position, Position)>::default();
        let mut walked = None;
        if found.index_fits && version == rule.version() {
            // an index that cannot be brought up to date is made again: it is only a cache
            walked = follow(&log, &mut index, &rule, from).ok();
        }
        let mut walked = match walked {
            Some(it) => it,
            None => {
                index.reset(rule.version())?;
                from = nothing;
                follow(&log, &mut index, &rule, from)?
            }
        };
        if from == nothing && walked.something {
            index.flush()?;
            (from, walked.since, opening.index_made_again) = (log.covers(), 0, true);
        }
        opening.damage = walked.damage;

        let store = Store {
            files,
            rule,
            settings,
            log: RwLock::new(Writer { log, since: walked.since, flushed: from }),
            index: RwLock::new(index),
            stopped: AtomicBool::new(false),
            writing: Arc::default(),
            #[cfg(feature = "mistakes")]
            mistaken: log_files,
            lock: None,
        };
        opening.loose = store.remove_loose(&walked.loose)?;
        Ok((store, opening))
    }

    /// Remove the files of pieces that were not finished, or whose removal was not. On a full disk there may
    /// be no room to say so in the log: the store is open then, but stopped, and answers reads.
    fn remove_loose(&self, loose: &[Id]) -> Result<usize> {
        let mut w = self.writer()?;
        for hash in loose {
            match self.remove_file(&mut w, hash) {
                Err(Error::Full) if self.is_stopped() => return Ok(0),
                done => done?,
            }
        }
        if w.since >= self.settings.flush_every.max(1) {
            self.flush_index(&mut w)?;
        }
        Ok(loose.len())
    }

    /// Whether an earlier error stopped the store: see "After an error" above.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// What a sync promises on these files. With [`Durability::BestEffort`] what was confirmed may be lost
    /// when the power goes.
    pub fn durability(&self) -> Durability {
        self.files.durability()
    }

    /// Free bytes on the volume, if the host says.
    pub fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }

    /// Make the index safe as it is now. Nothing is lost without it: opening reads the log again from the
    /// index's last flush.
    pub fn flush(&self) -> Result<()> {
        let mut w = self.writer()?;
        self.flush_index(&mut w)
    }

    /// Close the store: flush the index and let the lock go. Dropping the store without this loses nothing,
    /// and the next open reads more of the log. The store is closed also when this gives an error.
    pub fn close(self) -> Result<()> {
        let covers = {
            let mut w = self.writer()?;
            self.flush_index(&mut w)?;
            w.log.covers()
        };
        let Store { files, log, index, lock, .. } = self;
        // the index writes once more when it goes
        drop(index);
        drop(log);
        let done = match files.durability() {
            Durability::Synced => Ok(()),
            Durability::BestEffort => write_closed(&*files, covers),
        };
        drop(lock);
        done
    }

    /// The log, to change it. `Error::Stopped` after an earlier error, or if a thread panicked in a change.
    fn writer(&self) -> Result<RwLockWriteGuard<'_, Writer<F>>> {
        let w = self.log.write().map_err(|_| {
            self.stopped.store(true, Ordering::Release);
            Error::Stopped
        })?;
        match self.is_stopped() {
            true => Err(Error::Stopped),
            false => Ok(w),
        }
    }

    /// The index, to ask it. Whoever wants the log too takes the log first.
    fn index(&self) -> RwLockReadGuard<'_, I> {
        self.index.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// An answer of the index. After an error it answers nothing more, and the store stops.
    fn asked<T>(&self, answer: Result<T>) -> Result<T> {
        if !matches!(answer, Ok(_) | Err(Error::Invalid(_))) {
            self.stopped.store(true, Ordering::Release);
        }
        answer
    }

    /// What the log did. If it stopped, so does the store.
    fn done<T>(&self, w: &Writer<F>, done: Result<T>) -> Result<T> {
        if w.log.is_stopped() {
            self.stopped.store(true, Ordering::Release);
        }
        done
    }

    /// Tell the index of a commit the log has synced, and flush it if it is time.
    fn tell(&self, w: &mut Writer<F>, commit: &Commit) -> Result<()> {
        let told = self.index.write().unwrap_or_else(PoisonError::into_inner).add(commit);
        if told.is_err() {
            // whatever the error: the log has something the index does not know
            self.stopped.store(true, Ordering::Release);
        }
        told?;
        self.count(w)
    }

    fn count(&self, w: &mut Writer<F>) -> Result<()> {
        w.since = w.since.saturating_add(1);
        match w.since >= self.settings.flush_every.max(1) {
            true => self.flush_index(w),
            false => Ok(()),
        }
    }

    fn flush_index(&self, w: &mut Writer<F>) -> Result<()> {
        let covers = w.log.covers();
        let mut index = self.index.write().unwrap_or_else(PoisonError::into_inner);
        let (a, b, _) = index.covers();
        let flushed = if (a, b) == covers {
            index.flush()
        } else {
            // the log took back what it had begun: there is nothing in it for the index but the position
            let nothing = Commit { covers: covers.0, covers_facts: covers.1, ..Commit::default() };
            index.add(&nothing).and_then(|()| index.flush())
        };
        drop(index);
        self.asked(flushed)?;
        (w.since, w.flushed) = (0, covers);
        Ok(())
    }
}

/// On a disk that does not keep syncs: delete an index the store was not closed with, before anybody reads it.
fn distrust<F: Files>(files: &F, log_files: &Arc<LogFiles<F>>, settings: log::Settings) -> Result<()> {
    let closed = take_closed(files)?;
    // the system's files know what a sync promises only once a file that is there was opened
    if files.open(INDEX, false)?.is_none() || files.durability() == Durability::Synced {
        return Ok(());
    }
    // the log may have gone on after that close, or have lost its end
    let same = |covers| Log::open(log_files.clone(), settings, covers).is_ok_and(|(log, _)| log.covers() == covers);
    if !closed.is_some_and(same) {
        files.delete(INDEX)?;
    }
    Ok(())
}

fn write_closed<F: Files>(files: &F, covers: (Position, Position)) -> Result<()> {
    let mut b = CLOSED_MAGIC.to_vec();
    for n in [covers.0.segment, covers.0.offset, covers.1.segment, covers.1.offset] {
        b.extend(n.to_le_bytes());
    }
    b.extend(crc32fast::hash(&b).to_le_bytes());
    let f = files.open(CLOSED, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
    f.write_at(&b, 0)?;
    f.sync()
}

/// Where the store was closed, if it was. The word counts once: it is taken away here.
fn take_closed<F: Files>(files: &F) -> Result<Option<(Position, Position)>> {
    let Some(f) = files.open(CLOSED, false)? else { return Ok(None) };
    let mut b = [0; 28];
    let n = f.read_at(&mut b, 0)?;
    if n > 0 {
        f.truncate(0)?;
        f.sync()?;
    }
    let (said, crc) = b.split_at(24);
    if n < b.len() || said[..8] != CLOSED_MAGIC || crc != crc32fast::hash(said).to_le_bytes() {
        return Ok(None);
    }
    let n = |i: usize| said[8 + i * 4..12 + i * 4].iter().rev().fold(0, |n, b| n << 8 | u32::from(*b));
    Ok(Some((Position { segment: n(0), offset: n(1) }, Position { segment: n(2), offset: n(3) })))
}

/// What was read from the log into the index.
struct Walked {
    damage: Vec<Damage>,
    /// Commits the index was told of since its last flush.
    since: u32,
    /// There was a commit with something in it.
    something: bool,
    /// The files of pieces that are none.
    loose: Vec<Id>,
}

/// Read the log into the index from `from` on.
fn follow<F: Files, I: Index, R: Rule>(
    log: &Log<F>,
    index: &mut I,
    rule: &R,
    from: (Position, Position),
) -> Result<Walked> {
    let (mut since, mut something) = (0, false);
    let mut add = |index: &mut I, commit: &Commit| {
        index.add(commit)?;
        since += 1;
        if since >= FLUSH_WALK {
            index.flush()?;
            since = 0;
        }
        Ok::<_, Error>(())
    };
    // commits of statements alone are put together: the index has every one of them or none
    let mut together: Option<Commit> = None;
    let damage = log.walk(from, rule, &mut |commit| {
        something |= !only_entries(&commit) || !commit.entries.is_empty();
        if let Some(before) = &mut together {
            if only_entries(before) && only_entries(&commit) && before.entries.len() < AT_ONCE {
                before.entries.extend(commit.entries);
                (before.covers, before.covers_facts) = (commit.covers, commit.covers_facts);
                return Ok(());
            }
            add(index, before)?;
        }
        together = Some(commit);
        Ok(())
    })?;
    if let Some(last) = &together {
        add(index, last)?;
    }
    let (a, b, _) = index.covers();
    if (a, b) != log.covers() {
        return Err(Error::Invalid("an index that does not follow the log"));
    }
    let mut loose = vec![];
    index.facts(LOOSE, &[], &mut |key, _| {
        loose.extend(Id::try_from(key).ok());
        Walk::On
    })?;
    Ok(Walked { damage, since, something, loose })
}

fn only_entries(c: &Commit) -> bool {
    c.erased.is_empty() && c.facts.is_empty() && c.moved.is_empty()
}

/// A space a caller may use: the log keeps two for itself.
fn callers(space: Space) -> Result<()> {
    match space {
        PIECES | LOOSE => Err(Error::Invalid("a space the log keeps for itself")),
        _ => Ok(()),
    }
}
