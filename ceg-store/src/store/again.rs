//! An index that breaks while the store runs is made again from the log, in place.
//!
//! The index is only a cache, so one bad block of it must not stop a store. Its engine answers nothing after one failed read,
//! and it may panic. So every question to it and every change of it goes through [`Store::ask`] or [`Store::alter`]: an
//! error or a panic there marks the index as broken, and from then on nobody asks it. The answer is
//! `Error::IndexBroken`, and it goes up to whoever has the right to mend:
//!
//! - a read, once it has let go of every lock ([`Store::asking`]);
//! - a change, which has the log already ([`Store::changing`]). If its commit is in the log, reading the log into the new
//!   index brings it, and it is not written again.
//!
//! Then the call is made again. Whoever comes second finds the index mended.
//!
//! **Twice, then no more**, until something was flushed in the ordinary way or the host says [`Store::index_try_again`]:
//! else a disk that is going would keep the store busy with nothing else. What needs the index gives `Error::IndexBroken`
//! then, and the store goes on with the rest.
//!
//! What cannot be caught: a panic in a program that is built with `panic = "abort"`, and a second panic during the first.
use super::{
    follow,
    found::{self, Found},
    lost, lost_names, name_again, write_down, LogFiles, Store, Writer, FLUSH_WALK, MORE,
};
use crate::{
    files::Files,
    index::Index,
    log::{Log, RESERVE_WHOLE},
    types::{Number, Rule},
    Error, Result,
};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, MutexGuard, PoisonError,
    },
};

/// So often in a row.
const TIMES: u32 = 2;

/// Why an index had to be made again.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Broke {
    /// A block of it did not match its checksum.
    Damaged {
        /// The file.
        file: String,
        /// The block's first byte.
        at: u64,
    },
    /// There was no room for it.
    Full,
    /// The file layer gave an error.
    Io,
    /// Its engine panicked.
    Panicked,
    /// It gave another error, or answered nothing any more.
    Stopped,
    /// Nothing broke: it was made from the log of another store. Nothing was taken from it.
    OtherLog,
    /// Nothing broke: it is an older index of this very store, from a backup or a copied folder, from before a part of the
    /// log that it goes up to was tidied. One that is only behind is brought up to date, and nothing is said.
    Older,
}

/// The index broke while the store ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexNews {
    /// Why.
    pub why: Broke,
    /// `None`: it is being made again just now, and whoever needs it waits. Else whether that went well.
    pub made_again: Option<bool>,
    /// The number that the next statement was to get then: at most so many rows are read again. The store has no clock.
    pub before: Number,
    /// The log of facts has lost records, and the names of those went with this index: see [`super::Opening::facts_lost`],
    /// which every later open says.
    pub facts_lost: bool,
    /// The same of the statements: [`super::Opening::statements_lost`].
    pub statements_lost: bool,
    /// How many losses are written down since then: [`super::Opening::counts`].
    pub counts: lost::Counts,
}

/// Something that does not work any more, and since when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Halt {
    /// Why. For a store that stopped `Damaged` and `Io` are the log's.
    pub why: Broke,
    /// The number that the next statement was to get then.
    pub before: Number,
}

/// What a host can ask at any time, without trying a change: [`Store::trouble`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trouble {
    /// The store takes no change any more, and reads go on. Open it anew: drop this one first, for as long as anybody
    /// holds it the folder is locked.
    pub stopped: Option<Halt>,
    /// There is no index, and what needs it gives an error; the rest goes on, also [`Store::read`]. For `Broke::Full` that is
    /// `Error::Full`: it waits for room, and the next call that needs it when there is more has it back. For any other
    /// reason it is `Error::IndexBroken`, until somebody calls [`Store::index_try_again`].
    pub no_index: Option<Halt>,
    /// If it waits for room: so many bytes should be free, at least, and always more than were free when it was tried last. 0 if only the end of it has to be told: that takes little.
    pub room_at_least: u64,
    /// So often the index found no room for a flush since this store was opened, and went on from its file. Nothing was
    /// lost but proofs that were set since the flush before.
    pub no_room: u32,
    /// So many bytes are kept back for erasures, so that one finds room for its record on a full disk. An erasure, a tidying
    /// or an open used them, or there was no room for them, if this is less than [`crate::log::RESERVE_WHOLE`]; they come back when there is.
    pub reserve: u64,
    /// So many bytes are missing from it, as the last change found it. While there is no room for them whatever adds something is
    /// refused with `Error::Full`, also what would fit itself, and erasing goes on. That is the log's want of room, and
    /// `no_index` with `room_at_least` is the index's: either can be there without the other.
    pub reserve_missing: u64,
}

#[derive(Default)]
pub(super) struct Broken {
    /// Nobody asks the index any more. Set only while it is held.
    is: AtomicBool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    why: Option<Broke>,
    times: u32,
    /// There was no room for it, and there was so much.
    waits: bool,
    room: Option<u64>,
    /// Its file was begun anew and is not whole: opened, it would not know all that is lost.
    unmade: bool,
    news: Vec<IndexNews>,
    /// Since when, if it is broken. 0: it is not, or nobody has looked yet.
    since: Number,
    no_room: u32,
    /// How much room it takes at least, if it has to be made.
    needs: u64,
    stopped: Option<Halt>,
}

pub(super) fn why(e: &Error) -> Broke {
    match e {
        Error::Damaged { file, at } => Broke::Damaged { file: file.clone(), at: *at },
        Error::Full => Broke::Full,
        Error::Io(_) => Broke::Io,
        Error::IndexBroken => Broke::Panicked,
        _ => Broke::Stopped,
    }
}

/// A panic of the index's engine is an error.
pub(super) fn caught<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    let (mut f, mut answer) = (Some(f), Err(Error::IndexBroken));
    caught_once(&mut || {
        if let Some(f) = f.take() {
            answer = f();
        }
    });
    answer
}

/// Compiled once, and not for every kind of answer.
fn caught_once(f: &mut dyn FnMut()) {
    // after a panic the answer is what it was before
    _ = catch_unwind(AssertUnwindSafe(f));
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    fn broken(&self) -> MutexGuard<'_, State> {
        self.broken.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(feature = "check")]
    pub(super) fn is_broken(&self) -> bool {
        self.broken.is.load(Ordering::Acquire)
    }

    /// Call this only while the index is held: then it is not the next one that is marked.
    pub(super) fn mark_broken(&self, e: &Error) {
        self.broken().why.get_or_insert_with(|| why(e));
        self.broken.is.store(true, Ordering::Release);
    }

    fn judged(&self, e: Error) -> Error {
        if !matches!(e, Error::Invalid(_)) {
            self.mark_broken(&e);
            return Error::IndexBroken;
        }
        e
    }

    /// Ask the index. `Error::IndexBroken`: it has to be made again first.
    pub(super) fn ask<T>(&self, f: impl FnOnce(&I) -> Result<T>) -> Result<T> {
        let index = self.index();
        if self.broken.is.load(Ordering::Acquire) {
            return Err(Error::IndexBroken);
        }
        caught(|| f(&index)).map_err(|e| self.judged(e))
    }

    /// Change the index. The same.
    pub(super) fn alter<T>(&self, f: impl FnOnce(&mut I) -> Result<T>) -> Result<T> {
        let mut index = self.index.write().unwrap_or_else(PoisonError::into_inner);
        if self.broken.is.load(Ordering::Acquire) {
            return Err(Error::IndexBroken);
        }
        caught(|| f(&mut index)).map_err(|e| self.judged(e))
    }

    /// A read from its beginning to its end, with no lock held: again, if the index broke in it.
    pub(super) fn asking<T>(&self, f: impl Fn() -> Result<T>) -> Result<T> {
        let mut full = false;
        loop {
            match f() {
                Err(Error::IndexBroken) => self.make_again_for_a_read(&mut full)?,
                done => return done,
            }
        }
    }

    #[inline(never)]
    fn make_again_for_a_read(&self, full: &mut bool) -> Result<()> {
        // not `writer`: a read does not care whether the store has stopped, but this does
        let mut w = self.log.write().unwrap_or_else(PoisonError::into_inner);
        self.make_again(&mut w, full)
    }

    /// A change, with the log. `f` gives `Error::IndexBroken` only as long as it has written nothing, or nothing that it
    /// would write a second time.
    pub(super) fn changing<T>(&self, mut f: impl FnMut(&mut Writer<F>) -> Result<T>) -> Result<T> {
        let (mut w, mut full) = (self.writer()?, false);
        loop {
            match f(&mut w) {
                Err(Error::IndexBroken) => self.make_again(&mut w, &mut full)?,
                done => {
                    self.after_a_change(&mut w);
                    return done;
                }
            }
        }
    }

    /// Compiled once, and not for each kind of change.
    #[inline(never)]
    pub(super) fn after_a_change(&self, w: &mut Writer<F>) {
        // for `Store::trouble`, which does not wait for the log
        self.reserve.store(w.log.reserve(), Ordering::Relaxed);
        // The log ends elsewhere, and it moves its end only after a commit was synced: so the first change after an open is safe, as far
        // as this volume keeps syncs, and the host was there to make it.
        if w.told.is_some_and(|then| then != w.log.covers()) {
            w.told = None;
            found::forget(&*self.files);
        }
    }

    /// Make the index again if it is broken. When this returns it is mended, or this is `Error::IndexBroken`.
    ///
    /// One that had no room is only opened again. That can happen as often as it takes, so what needs its flush would go on for
    /// ever: `full` says that it did so before for the same call, and then this is `Error::Full`. So it is where there is no
    /// room for the index at all: it waits, and nothing is tried before there is more.
    #[inline(never)]
    pub(super) fn make_again(&self, w: &mut Writer<F>, full: &mut bool) -> Result<()> {
        let mut index = self.index.write().unwrap_or_else(PoisonError::into_inner);
        while self.broken.is.load(Ordering::Acquire) {
            if self.is_stopped() {
                return Err(Error::Stopped);
            }
            let room = self.files.free_space().ok().flatten();
            let opens = {
                let mut state = self.broken();
                if state.since == 0 {
                    state.since = w.log.next_number();
                }
                // a host that does not say how much is free is asked by trying
                // a making is dear, so not for every few bytes that another program gives back
                let more = if state.unmade { MORE } else { 0 };
                if state.waits && room.is_some() && room <= state.room.map(|r| r.saturating_add(more)) {
                    return Err(Error::Full);
                }
                (state.waits, state.room) = (false, room);
                state.why == Some(Broke::Full) && !state.unmade
            };
            if opens {
                match self.open_again(w, &mut index) {
                    Err(Error::Full) => {
                        self.broken().waits = true;
                        return Err(Error::Full);
                    }
                    Err(_) => {}
                    Ok(()) if std::mem::replace(full, true) => return Err(Error::Full),
                    Ok(()) => return Ok(()),
                }
            }
            {
                let mut state = self.broken();
                if state.times >= TIMES {
                    return Err(Error::IndexBroken);
                }
                state.times += 1;
                // from here on its file is of no use before it is whole
                state.unmade = true;
                state.needs = state.needs.max(super::room_for(&*self.files, w.log.next_number()));
                // told before it begins, for it can take long
                let why = state.why.clone().unwrap_or(Broke::Stopped);
                state.news.push(IndexNews {
                    why,
                    made_again: None,
                    before: w.log.next_number(),
                    facts_lost: false,
                    statements_lost: false,
                    counts: lost::Counts::default(),
                });
            }
            let mut lost = (false, false);
            let made = self.make_once(w, &mut index, &mut lost);
            let counts = lost::counts(&*self.files).unwrap_or_default();
            let mut state = self.broken();
            if let Some(news) = state.news.last_mut() {
                news.made_again = Some(matches!(made, Ok(Ok(()))));
                (news.facts_lost, news.statements_lost, news.counts) = (lost.0, lost.1, counts);
            }
            // no room for it, or for the word that something was lost with it
            if let Err(Error::Full) | Ok(Err(Error::Full)) = made {
                (state.why, state.waits, state.times) = (Some(Broke::Full), true, state.times - 1);
                state.room = self.files.free_space().ok().flatten();
                // with so much it is tried again
                let tried = state.room.map_or(0, |r| r.saturating_add(MORE + 1));
                state.needs = super::more_than(room, state.needs).max(tried);
                return Err(Error::Full);
            }
            match made? {
                Ok(()) => {
                    (state.why, state.since, state.unmade, state.needs) = (None, 0, false, 0);
                    (w.since, w.flushed) = (0, w.log.covers());
                    self.broken.is.store(false, Ordering::Release);
                }
                Err(e) => state.why = Some(why(&e)),
            }
        }
        Ok(())
    }

    /// The disk was full, and the index took nothing more after that. Its file is as sound as it was at the last flush. So it
    /// is opened again, and told what the log has behind that; no flush is tried before the next one is due. For that it
    /// needs no room, as long as this fits into its cache. `Error::Full`: there was no room, to open it or to tell it. Then nobody may
    /// ask it, and its file stays as it is. Any other error: it is to be made again.
    fn open_again(&self, w: &mut Writer<F>, index: &mut I) -> Result<()> {
        #[cfg(feature = "check")]
        index.leave_file(false);
        caught(|| index.open_again())?;
        let (a, b, version) = index.covers();
        let salt = w.log.salts().0;
        if (a, b) == Default::default() && index.tied_to() != salt {
            // never flushed since it was begun, and it has nothing
            caught(|| index.tie(salt))?;
        }
        if version != self.rule.version() || index.tied_to() != salt {
            return Err(Error::Stopped);
        }
        caught(|| follow(&w.log, index, &self.rule, (a, b), u32::MAX))?;
        // what is safe is safe as before, `w.flushed`
        w.since = 0;
        let mut state = self.broken();
        (state.why, state.since, state.no_room) = (None, 0, state.no_room.saturating_add(1));
        drop(state);
        self.broken.is.store(false, Ordering::Release);
        Ok(())
    }

    /// The outer error is not the index's.
    fn make_once(&self, w: &Writer<F>, index: &mut I, lost: &mut (bool, bool)) -> Result<Result<()>> {
        // what it alone could name is gone with it
        let mut news = lost::news(&w.log, Default::default(), None, true, &[])?;
        lost_names(&*self.files, &*index, None, &mut news, &mut Found::default())?;
        *lost = (!news.lost.is_empty(), !news.statements.is_empty());
        write_down(&*self.files, &news)?;
        Ok(caught(|| {
            #[cfg(feature = "check")]
            index.leave_file(false);
            index.reset(self.rule.version())?;
            index.tie(w.log.salts().0)?;
            // The files of pieces that are being written are among the loose ones: none is removed.
            let mut walked = follow(&w.log, index, &self.rule, Default::default(), FLUSH_WALK)?;
            name_again(&w.log, index, &news.named, &mut walked)?;
            index.flush()
        }))
    }

    /// The index was flushed in the ordinary way: it works.
    pub(super) fn index_works(&self) {
        self.broken().times = 0;
    }

    /// How often the index broke since this store was opened, why, and whether it was made again. The oldest first. It is kept
    /// in memory only.
    ///
    /// This never waits for a making. So while a call takes long another thread learns here that the index is being made
    /// again (the last one has `made_again: None`), and of how many rows at most. What an **open** makes again is told of only in
    /// [`super::Opening`], when it is done: until then there is no store to ask.
    pub fn index_news(&self) -> Vec<IndexNews> {
        self.broken().news.clone()
    }

    /// What does not work now, and why. It never waits for a change or a making.
    pub fn trouble(&self) -> Trouble {
        let state = self.broken();
        let is_broken = self.broken.is.load(Ordering::Acquire);
        let index = state.why.clone().filter(|_| is_broken).map(|why| Halt { why, before: state.since });
        let room_at_least = if state.waits && state.unmade { state.needs } else { 0 };
        let reserve = self.reserve.load(Ordering::Relaxed);
        Trouble {
            stopped: state.stopped.clone(),
            no_index: index,
            room_at_least,
            no_room: state.no_room,
            reserve,
            reserve_missing: RESERVE_WHOLE.saturating_sub(reserve),
        }
    }

    /// The store takes no change from here on. The first reason counts.
    #[inline(never)]
    pub(super) fn stop(&self, e: Option<&Error>, log: &Log<LogFiles<F>>) {
        let why = e.map_or(Broke::Stopped, why);
        self.broken().stopped.get_or_insert(Halt { why, before: log.next_number() });
        self.stopped.store(true, Ordering::Release);
    }

    /// Something has changed, a disk or its room: an index that was given up (`Error::IndexBroken`) is made again by the
    /// next call that needs it, if it can be.
    pub fn index_try_again(&self) {
        self.broken().times = 0;
    }
}
