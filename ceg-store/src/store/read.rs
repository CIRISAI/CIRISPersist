//! Asking the store.
use super::{callers, Store, Writer};
use crate::{
    files::Files,
    index::{Index, Walk},
    log::Usage,
    types::{Held, Id, Key, Number, Rule, Space},
    Error, Result,
};
use std::sync::{PoisonError, RwLockReadGuard};

/// The text of a statement, as far as it is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Text {
    /// Byte for byte as it came.
    Whole(Vec<u8>),
    /// Its row was erased.
    Erased,
    /// The record does not match its checksum. To the caller the statement is missing: put it again.
    Damaged,
}

/// A statement of a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voice {
    /// What the index has of it.
    pub held: Held,
    /// What the log has of it.
    pub text: Text,
}

/// The first of a walk, not more than `limit`.
fn first<T>(limit: usize, walk: impl FnOnce(&mut dyn FnMut(T) -> Walk) -> Result<()>) -> Result<Vec<T>> {
    let mut all = vec![];
    if limit > 0 {
        walk(&mut |it| {
            all.push(it);
            if all.len() < limit {
                Walk::On
            } else {
                Walk::Stop
            }
        })?;
    }
    Ok(all)
}

impl<F: Files, I: Index, R: Rule> Store<F, I, R> {
    /// The log, to read bytes. It is taken before the index: then what the index says is where the log has it.
    pub(super) fn reader(&self) -> RwLockReadGuard<'_, Writer<F>> {
        self.log.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ask the index for a list.
    fn list<T>(&self, limit: usize, walk: impl FnOnce(&I, &mut dyn FnMut(T) -> Walk) -> Result<()>) -> Result<Vec<T>> {
        self.asked(first(limit, |f| walk(&self.index(), f)))
    }

    /// A stopped store cannot tell damage from what the step that failed did.
    pub(super) fn damage(&self, e: Error) -> Error {
        match e {
            Error::Damaged { .. } if self.is_stopped() => Error::Stopped,
            e => e,
        }
    }

    /// The text of a statement whose place is known to be right.
    fn voice(&self, w: &Writer<F>, held: Held) -> Result<Voice> {
        if held.erased {
            return Ok(Voice { held, text: Text::Erased });
        }
        match w.log.statement(held.at, &held.statement) {
            // another record has its place: not what the index was told of
            Ok(s) if (s.number, s.row) != (held.number, held.row) => Ok(Voice { held, text: Text::Damaged }),
            Ok(s) => Ok(match s.bytes {
                Some(b) => Voice { held, text: Text::Whole(b) },
                None => Voice { held: Held { erased: true, ..held }, text: Text::Erased },
            }),
            Err(e) => match self.damage(e) {
                Error::Damaged { .. } => Ok(Voice { held, text: Text::Damaged }),
                e => Err(e),
            },
        }
    }

    /// The voices of a row that are this statement, oldest first. More than one: it was put again after it
    /// was erased or damaged.
    fn copies(&self, id: &Id) -> Result<Vec<Held>> {
        let index = self.index();
        let Some(one) = self.asked(index.statement(id))? else { return Ok(vec![]) };
        let mut copies = vec![];
        self.asked(index.voices(&one.row, &mut |h| {
            if h.statement == *id {
                copies.push(h);
            }
            Walk::On
        }))?;
        Ok(copies)
    }

    /// The copy of a statement that can be read, or else the newest.
    pub(super) fn best(&self, w: &Writer<F>, id: &Id) -> Result<Option<Voice>> {
        let mut best = None;
        for held in self.copies(id)? {
            let voice = self.voice(w, held)?;
            let whole = matches!(voice.text, Text::Whole(_));
            best = Some(voice);
            if whole {
                break;
            }
        }
        Ok(best)
    }

    /// Is this statement held? The index alone is asked: it does not know whether the record is still sound.
    pub fn held(&self, statement: &Id) -> Result<Option<Held>> {
        let copies = self.copies(statement)?;
        Ok(copies.iter().find(|h| !h.erased).or(copies.last()).copied())
    }

    /// One statement by its id.
    pub fn statement(&self, id: &Id) -> Result<Option<Voice>> {
        self.best(&self.reader(), id)
    }

    /// A row: all of its voices, in order of arrival. Empty: it is not held.
    pub fn row(&self, row: &Id) -> Result<Vec<Voice>> {
        let w = self.reader();
        self.voices(row)?.into_iter().map(|held| self.voice(&w, held)).collect()
    }

    /// The text of what a list gave. It may have been erased or moved since.
    pub fn read(&self, held: &Held) -> Result<Voice> {
        let w = self.reader();
        let now = self.list(1, |i, f| i.feed(held.number.saturating_sub(1), f))?;
        match now.first() {
            Some(now) if (now.number, now.statement) == (held.number, held.statement) => self.voice(&w, *now),
            _ => Err(Error::Invalid("a statement that this store does not hold")),
        }
    }

    /// A row's voices, in order of arrival, without their text.
    pub fn voices(&self, row: &Id) -> Result<Vec<Held>> {
        self.list(usize::MAX, |i, f| i.voices(row, f))
    }

    /// Who names this row, newest first.
    pub fn namers(&self, named: &Id, limit: usize) -> Result<Vec<Held>> {
        self.list(limit, |i, f| i.namers(named, f))
    }

    /// The rows under a key, newest first.
    pub fn under(&self, key: &Key, limit: usize) -> Result<Vec<Held>> {
        self.list(limit, |i, f| i.under(key, f))
    }

    /// All rows of a room in these families, in order of arrival.
    pub fn room(&self, room: &Key, families: &[u16]) -> Result<Vec<Held>> {
        self.list(usize::MAX, |i, f| i.room(room, families, f))
    }

    /// What arrived after this number, in order of arrival. 0: from the beginning.
    pub fn feed(&self, after: Number, limit: usize) -> Result<Vec<Held>> {
        self.list(limit, |i, f| i.feed(after, f))
    }

    /// The ids of the rows held, in order of hash from `from` on, itself among them.
    pub fn rows_from(&self, from: &Id, limit: usize) -> Result<Vec<Id>> {
        self.list(limit, |i, f| i.rows_from(from, &mut |id| f(*id)))
    }

    /// Who names this row while it is not held, in order of arrival.
    pub fn waiting(&self, missing: &Id) -> Result<Vec<Held>> {
        self.list(usize::MAX, |i, f| i.waiting(missing, f))
    }

    /// The proof of a statement and the version of the rules it was made under.
    pub fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>> {
        self.asked(self.index().proof(number))
    }

    /// One of this device's own facts. `Error::Damaged`: there is one, and it cannot be read.
    pub fn fact(&self, space: Space, key: &[u8]) -> Result<Option<Vec<u8>>> {
        callers(space)?;
        let w = self.reader();
        let Some(at) = self.asked(self.index().fact(space, key))? else { return Ok(None) };
        w.log.fact(at, space, key).map(Some).map_err(|e| self.damage(e))
    }

    /// The keys of a space from `from` on, in order.
    pub fn facts(&self, space: Space, from: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        callers(space)?;
        self.keys(space, from, limit)
    }

    pub(super) fn keys(&self, space: Space, from: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        self.list(limit, |i, f| i.facts(space, from, &mut |key, _| f(key.to_vec())))
    }

    /// How many segments of statements there are. All but the last can be tidied.
    pub fn segments(&self) -> u32 {
        self.reader().log.segments()
    }

    /// How much of a segment of statements is needed. This reads the segment.
    pub fn usage(&self, segment: u32) -> Result<Usage> {
        self.reader().log.usage(segment).map_err(|e| self.damage(e))
    }

    /// How much of this device's own facts is needed. This reads all of them.
    pub fn usage_facts(&self) -> Result<Usage> {
        self.reader().log.usage_facts().map_err(|e| self.damage(e))
    }
}
