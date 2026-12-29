//! Changing the store: always the log first, synced, then the index.
use super::{read::During, Store, Text, Writer};
use crate::{
    files::Files,
    index::{Commit, Index},
    log::{Change, Harm},
    types::{At, Id, Number, Put, Rule, Space},
    Error, Result,
};
use std::{collections::HashMap, sync::PoisonError};

/// What became of a statement that was put.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    /// Its number in order of arrival.
    pub number: Number,
    /// This call wrote it. False: it was held and could be read, or it was given twice and this is not the
    /// first time.
    pub new: bool,
}

/// The index is told of so many moved statements at once.
const MOVES: usize = 256;

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// Where a fact is now. For the log, which asks while it is being changed.
    pub(super) fn at(&self, space: Space, key: &[u8]) -> Result<Option<At>> {
        self.ask(|index| index.fact(space, key))
    }

    /// Keep statements in one commit: all of them or none. They are safe when this returns.
    ///
    /// What became of each, in the order given. A statement that is held already and can be read is not written
    /// again and keeps its number. One that was erased or is damaged is written anew and gets a new number:
    /// whether an erased one may be is the caller's to decide.
    /// The lists then have two copies of a damaged one: see [`Text::Damaged`].
    pub fn put(&self, puts: &[Put]) -> Result<Vec<Kept>> {
        self.changing(|w| self.put_now(w, puts))
    }

    fn put_now(&self, w: &mut Writer<F>, puts: &[Put]) -> Result<Vec<Kept>> {
        let mut numbers: HashMap<Id, Number> = HashMap::with_capacity(puts.len());
        let (mut kept, mut new) = (Vec::with_capacity(puts.len()), Vec::with_capacity(puts.len()));
        let mut next = w.log.next_number();
        for p in puts {
            let there = match numbers.get(&p.statement) {
                Some(number) => Some(*number),
                None => {
                    let best = self.best(During::Nothing, &p.statement)?.flatten();
                    best.filter(|v| matches!(v.text, Text::Whole(_))).map(|v| v.held.number)
                }
            };
            let number = there.unwrap_or(next);
            if there.is_none() {
                new.push(*p);
                next += 1;
            }
            numbers.insert(p.statement, number);
            kept.push(Kept { number, new: there.is_none() });
        }
        if !new.is_empty() {
            self.keep(w, &new)?;
        }
        Ok(kept)
    }

    fn keep(&self, w: &mut Writer<F>, new: &[Put]) -> Result<()> {
        #[cfg(feature = "mistakes")]
        if let Some(done) = self.keep_wrongly(w, new) {
            return done;
        }
        let kept = w.log.put(new, &self.rule);
        let commit = self.done(w, kept)?;
        self.tell(w, &commit)
    }

    /// Erase a row: the text of **all** its voices. When this returns it is in no file of the store, and a
    /// power cut in the middle does not bring it back. The row keeps its numbers and its place in every list.
    /// What the rule read from the text stays, and so may a proof's bytes ([`Store::set_proof`]).
    ///
    /// How many voices were erased; 0 if none was left to erase. Why it was erased is a fact the caller may
    /// keep, and a piece of bytes that a statement stood for is removed by itself.
    pub fn erase(&self, row: &Id) -> Result<usize> {
        self.changing(|w| {
            let voices = self.of_row(row)?;
            let left = voices.iter().filter(|v| !v.erased).count();
            if left > 0 {
                let places: Vec<At> = voices.iter().map(|v| v.at).collect();
                self.overwrite(w, row, &places)?;
            }
            Ok(left)
        })
    }

    /// Erase one statement by its id, with the promise of [`Store::erase`], and leave the other voices of its row as
    /// they are. It keeps its number and its place in the feed and in the lists that keep erased statements.
    ///
    /// True: something was erased. False: the statement is not held, or was erased already, and nothing was
    /// written. If it was the last voice of its row, the row is as after [`Store::erase`]: no read tells the two
    /// apart, and a voice that comes later is a new one after either.
    ///
    /// A statement that was put again after it was damaged is there twice, and all of its copies go, each in a
    /// commit of its own. So a power cut before this returns can leave some of them. The oldest goes first: as long
    /// as the statement can be read it is not erased, and asking again does the rest.
    pub fn erase_voice(&self, statement: &Id) -> Result<bool> {
        self.changing(|w| {
            let mut some = false;
            for v in self.copies(statement)?.iter().filter(|v| !v.erased) {
                let erased = w.log.erase_voice(&v.row, v.number, v.at, &self.rule);
                let commit = self.done(w, erased)?;
                some = true;
                self.tell(w, &commit)?;
            }
            Ok(some)
        })
    }

    fn overwrite(&self, w: &mut Writer<F>, row: &Id, places: &[At]) -> Result<()> {
        #[cfg(feature = "mistakes")]
        if let Some(done) = self.overwrite_wrongly(w, row, places) {
            return done;
        }
        let erased = w.log.erase(row, places, &self.rule);
        let commit = self.done(w, erased)?;
        self.tell(w, &commit)
    }

    /// Change this device's own facts in one commit: all of them or none. They are safe when this returns,
    /// and a value that was replaced or deleted is in no file. If a key is there twice, the last one counts.
    ///
    /// **That is said of values, not of keys.** A key lies in plain in the log and in the index, and stays in
    /// both after its fact was deleted, for nobody can say how long. Put nothing into a key that has to be gone
    /// some day: a hash with a secret of this device in it, or a number, in place of a name.
    ///
    /// The statements are another log: a statement and a fact cannot be kept in one commit.
    pub fn change(&self, changes: &[Change]) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        self.changing(|w| {
            let changed = w.log.change(changes, &|space, key| self.at(space, key));
            let commit = self.done(w, changed)?;
            self.tell(w, &commit)
        })
    }

    /// Keep the proof of a statement, made under this version of the rules. It is in the index alone: it may
    /// be lost, and is made once more then. An erased row takes none.
    ///
    /// An erasure takes the proof away too, but its bytes are not overwritten and may stay in the index's file.
    /// So a proof must not quote its statement.
    pub fn set_proof(&self, number: Number, rules: u64, proof: &[u8]) -> Result<()> {
        self.set_proofs(&[(number, rules, proof)])
    }

    /// The same for several, all of them or none: number, version of the rules, proof. `Error::Invalid`: there is no
    /// statement with one of the numbers, and nothing was kept.
    ///
    /// Every read waits while the index takes them, so give some hundreds at once and not all there are.
    pub fn set_proofs(&self, proofs: &[(Number, u64, &[u8])]) -> Result<()> {
        if proofs.is_empty() {
            return Ok(());
        }
        self.changing(|w| {
            self.alter(|index| index.set_proofs(proofs))?;
            self.count(w)
        })
    }

    /// Write a segment of statements anew without the room of erased texts. False: there is nothing to gain.
    ///
    /// The store goes on meanwhile, in reading and in changing: it is held only at the beginning (where the
    /// index may have to be flushed) and at the end. A segment with damage in it is left as it is
    /// (`Error::Damaged`: tell an operator). What the log wrote over because nobody could read it stays
    /// in the new file as a mark, so that every open that makes the index again tells of it. After an error that did not stop the store nothing has changed.
    pub fn tidy(&self, segment: u32) -> Result<bool> {
        let _one = self.tidying.lock().unwrap_or_else(PoisonError::into_inner);
        let mut t = self.changing(|w| {
            if segment >= w.log.segments() {
                return Err(Error::Invalid("tidying a segment that is still in use"));
            }
            if w.flushed.0.segment <= segment {
                self.flush_index(w)?;
            }
            let safe = w.flushed.0;
            let begun = w.log.begin_tidy(segment, safe);
            self.done(w, begun)
        })?;
        let steps = loop {
            match t.step() {
                Ok(true) if self.is_stopped() => break Err(Error::Stopped),
                Ok(true) => {}
                done => break done,
            }
        };
        let mut w = self.writer()?;
        if let Err(e) = steps {
            let given_up = w.log.give_up_tidy(t);
            self.done(&w, given_up)?;
            return Err(e);
        }
        let tidied = w.log.finish_tidy(&mut t);
        self.look_at_reserve(&w);
        let Some(mut commit) = self.done(&w, tidied)? else { return Ok(false) };
        // Every read waits while a commit is applied, so not all moves at once. Until the last part the index
        // covers what it covered: should it be read again from there, it is told of all of them once more.
        let (covers, covers_facts, _) = self.index().covers();
        for moved in std::mem::take(&mut commit.moved).chunks(MOVES) {
            if self.add(&Commit { moved: moved.to_vec(), covers, covers_facts, ..Commit::default() }).is_err() {
                // the last part finds that too, and sees to it
                break;
            }
        }
        self.tell(&mut w, &commit)?;
        Ok(true)
    }

    /// One step of tidying this device's own facts, from the oldest segment on. False: there is nothing more
    /// to do. A step writes facts again also if all of them are needed, so ask [`Store::usage_facts`] first
    /// and go on until enough is gained.
    ///
    /// This is also what removes the keys of facts that were deleted from the log: a key goes with the segment it
    /// is in, once everything before and in it is needed no more. The index's file may have it still.
    ///
    /// What cannot be read stops this with `Error::Damaged`, for it may have been a fact that is needed: a damaged record, a
    /// segment that is gone, zeros that the log did not write. **That means: stop and tell an operator.** No code goes on to
    /// `give_up_damaged` by itself. What the log wrote over itself, for a fact that was damaged and written anew, does
    /// not stop this.
    ///
    /// With `give_up_damaged` it is deleted with its segment. The store writes that down first, for the log has no trace of it
    /// afterwards. The index still names the keys, and reading one says "damaged"; should the index ever be lost nobody
    /// knows them, and [`Opening::facts_lost`](super::Opening) is true.
    pub fn tidy_facts(&self, give_up_damaged: bool) -> Result<bool> {
        self.changing(|w| self.tidy_facts_now(w, give_up_damaged))
    }

    fn tidy_facts_now(&self, w: &mut Writer<F>, give_up_damaged: bool) -> Result<bool> {
        // what is needed no more goes only as far as the index is safe without it
        if w.flushed != w.log.covers() {
            self.flush_index(w)?;
        }
        let safe = w.flushed.1;
        let mut tidied = w.log.tidy_facts(safe, &|space, key| self.at(space, key), false);
        if let (true, Err(Error::Damaged { file, at }), false) = (give_up_damaged, &tidied, w.log.is_stopped()) {
            let mark = super::lost::mark_of(Harm::Hole, file, *at);
            super::lost::say(&*self.files, super::lost::INDEXED, &[mark], true)?;
            tidied = w.log.tidy_facts(safe, &|space, key| self.at(space, key), true);
        }
        let Some(commit) = self.done(w, tidied)? else { return Ok(false) };
        self.tell(w, &commit)?;
        Ok(true)
    }
}
