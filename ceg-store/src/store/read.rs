//! Asking the store.
use super::{callers, Store, Writer};
use crate::{
    files::Files,
    index::{Index, Walk},
    log::Usage,
    types::{Held, Id, Key, Number, Rule, Space},
    Error, Result,
};
use std::sync::RwLockReadGuard;

/// The text of a statement, as far as it is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Text {
    /// Byte for byte as it came.
    Whole(Vec<u8>),
    /// Its row was erased.
    Erased,
    /// The record does not match its checksum. To the caller the statement is missing: put it again.
    ///
    /// What the statement said cannot be read any more, so here an index that was kept and one that was made again
    /// differ. The kept one still lists the statement under its keys, among those who name a row or wait for
    /// one, and in its room; the other has it only in the feed and among the voices of its row, if the head of
    /// the record is sound. Put again, the statement is in every list of both under its new number, and the
    /// kept index has the damaged copy there too. So take a statement once by its id, the highest number.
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

/// When a read is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum During {
    /// Somebody may be changing the store.
    Changes,
    /// Every change is kept out, or this is the one who changes it.
    Nothing,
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
    /// Keep every change out.
    pub(super) fn no_changes(&self) -> RwLockReadGuard<'_, Writer<F>> {
        self.log.read()
    }

    /// Read what the index and the log have to say together. `read` is first called while changes go on and gives
    /// `None` where it is in doubt; then once more with every change kept out, where it is never in doubt.
    pub(super) fn together<T>(&self, read: impl Fn(During) -> Result<Option<T>>) -> Result<T> {
        self.asking(|| {
            if let Some(it) = read(During::Changes)? {
                return Ok(it);
            }
            let _kept_out = self.no_changes();
            read(During::Nothing)?.ok_or(Error::Stopped)
        })
    }

    /// What the log's reader said. An error during changes is a doubt: the place may be an old one.
    pub(super) fn told<T>(&self, during: During, said: Result<T>) -> Result<Option<T>> {
        match (said, during) {
            (Ok(it), _) => Ok(Some(it)),
            (Err(_), During::Changes) => Ok(None),
            // a stopped store cannot tell damage from what the step that failed did
            (Err(Error::Damaged { .. }), _) if self.is_stopped() => Err(Error::Stopped),
            (Err(e), _) => Err(e),
        }
    }

    /// Ask the index for a list.
    fn list<T>(&self, limit: usize, walk: impl FnOnce(&I, &mut dyn FnMut(T) -> Walk) -> Result<()>) -> Result<Vec<T>> {
        self.ask(|index| first(limit, |f| walk(index, f)))
    }

    /// A row's voices.
    pub(super) fn of_row(&self, row: &Id) -> Result<Vec<Held>> {
        self.list(usize::MAX, |i, f| i.voices(row, f))
    }

    /// The text of what the index has just said.
    fn voice(&self, during: During, held: Held) -> Result<Option<Voice>> {
        if held.erased {
            return Ok(Some(Voice { held, text: Text::Erased }));
        }
        let damaged = Ok(Some(Voice { held, text: Text::Damaged }));
        match self.told(during, self.reader.statement(held.at, &held.statement)) {
            // another record has its place: not what the index was told of
            Ok(Some(s)) if (s.number, s.row) != (held.number, held.row) => match during {
                During::Changes => Ok(None),
                During::Nothing => damaged,
            },
            Ok(Some(s)) => Ok(Some(match s.bytes {
                Some(b) => Voice { held, text: Text::Whole(b) },
                None => Voice { held: Held { erased: true, ..held }, text: Text::Erased },
            })),
            Ok(None) => Ok(None),
            Err(Error::Damaged { .. }) => damaged,
            Err(e) => Err(e),
        }
    }

    /// The voices of a row that are this statement, oldest first. More than one: it was put again after it
    /// was erased or damaged.
    pub(super) fn copies(&self, id: &Id) -> Result<Vec<Held>> {
        self.ask(|index| {
            let Some(one) = index.statement(id)? else { return Ok(vec![]) };
            let mut copies = vec![];
            index.voices(&one.row, &mut |h| {
                if h.statement == *id {
                    copies.push(h);
                }
                Walk::On
            })?;
            Ok(copies)
        })
    }

    /// The copy of a statement that can be read, or else the newest.
    ///
    /// The outer `None` is a doubt.
    pub(super) fn best(&self, during: During, id: &Id) -> Result<Option<Option<Voice>>> {
        let mut best = None;
        for held in self.copies(id)? {
            let Some(voice) = self.voice(during, held)? else { return Ok(None) };
            let whole = matches!(voice.text, Text::Whole(_));
            best = Some(voice);
            if whole {
                break;
            }
        }
        Ok(Some(best))
    }

    /// Is this statement held? The index alone is asked: it does not know whether the record is still sound.
    pub fn held(&self, statement: &Id) -> Result<Option<Held>> {
        let copies = self.asking(|| self.copies(statement))?;
        Ok(copies.iter().find(|h| !h.erased).or(copies.last()).copied())
    }

    /// One statement by its id.
    pub fn statement(&self, id: &Id) -> Result<Option<Voice>> {
        self.together(|during| self.best(during, id))
    }

    /// A row: all of its voices, in order of arrival. Empty: it is not held.
    pub fn row(&self, row: &Id) -> Result<Vec<Voice>> {
        self.together(|during| {
            let held = self.of_row(row)?;
            // the log has overwritten this one, and the index was not told of it yet
            let mut ahead = false;
            let mut voices = Vec::with_capacity(held.len());
            for held in held {
                let Some(voice) = self.voice(during, held)? else { return Ok(None) };
                ahead |= voice.held.erased && !held.erased;
                voices.push(voice);
            }
            // a row is erased as one: not some of it here and the rest a moment later
            let half = ahead && voices.iter().any(|v| !v.held.erased);
            Ok((during == During::Nothing || !half).then_some(voices))
        })
    }

    /// The text of what a list gave. It may have been erased or moved since. Without an index it is read
    /// from the place that `held` says. If it cannot be read there this gives `Error::IndexBroken`, for nobody can say then
    /// whether it is damaged or was only moved.
    pub fn read(&self, held: &Held) -> Result<Voice> {
        let read = self.together(|during| {
            let now = self.list(1, |i, f| i.feed(held.number.saturating_sub(1), f))?;
            match now.first() {
                Some(now) if (now.number, now.statement) == (held.number, held.statement) => self.voice(during, *now),
                _ => Err(Error::Invalid("a statement that this store does not hold")),
            }
        });
        match read {
            // a store that has stopped says so, also where it is the index that cannot be asked
            Err(e @ (Error::IndexBroken | Error::Full | Error::Stopped)) => {
                let _kept_out = self.no_changes();
                match self.voice(During::Nothing, *held)?.ok_or(Error::Stopped)? {
                    Voice { text: Text::Damaged, .. } => Err(e),
                    voice => Ok(voice),
                }
            }
            read => read,
        }
    }

    /// A row's voices, in order of arrival, without their text.
    pub fn voices(&self, row: &Id) -> Result<Vec<Held>> {
        self.asking(|| self.of_row(row))
    }

    /// Who names this row, newest first.
    pub fn namers(&self, named: &Id, limit: usize) -> Result<Vec<Held>> {
        self.asking(|| self.list(limit, |i, f| i.namers(named, f)))
    }

    /// The rows under a key, newest first.
    pub fn under(&self, key: &Key, limit: usize) -> Result<Vec<Held>> {
        self.asking(|| self.list(limit, |i, f| i.under(key, f)))
    }

    /// All rows of a room in these families, in order of arrival.
    pub fn room(&self, room: &Key, families: &[u16]) -> Result<Vec<Held>> {
        self.asking(|| self.list(usize::MAX, |i, f| i.room(room, families, f)))
    }

    /// What arrived after this number, in order of arrival. 0: from the beginning.
    pub fn feed(&self, after: Number, limit: usize) -> Result<Vec<Held>> {
        self.asking(|| self.list(limit, |i, f| i.feed(after, f)))
    }

    /// The ids of the rows held, in order of hash from `from` on, itself among them.
    pub fn rows_from(&self, from: &Id, limit: usize) -> Result<Vec<Id>> {
        self.asking(|| self.list(limit, |i, f| i.rows_from(from, &mut |id| f(*id))))
    }

    /// The ids of the rows under any of these keys (`Reading::by_row`), in order of the id, those after `after`,
    /// each once. A row is there as long as one of its voices under the keys is not erased. For the next page
    /// give the last id of this one.
    pub fn rows_under(&self, keys: &[Key], after: Option<&Id>, limit: usize) -> Result<Vec<Id>> {
        self.asking(|| self.list(limit, |i, f| i.rows_under(keys, after, &mut |id| f(*id))))
    }

    /// The ids of the statements held, in order of hash from `from` on, itself among them, without the erased ones.
    pub fn statements_from(&self, from: &Id, limit: usize) -> Result<Vec<Id>> {
        self.asking(|| self.list(limit, |i, f| i.statements_from(from, &mut |id| f(*id))))
    }

    /// The statement that arrived last, erased or not. `None`: there has been none.
    pub fn newest(&self) -> Result<Option<Held>> {
        self.asking(|| self.ask(|index| index.newest()))
    }

    /// Who names this row while it is not held, in order of arrival.
    pub fn waiting(&self, missing: &Id) -> Result<Vec<Held>> {
        self.asking(|| self.list(usize::MAX, |i, f| i.waiting(missing, f)))
    }

    /// The proof of a statement and the version of the rules it was made under.
    pub fn proof(&self, number: Number) -> Result<Option<(u64, Vec<u8>)>> {
        self.asking(|| self.ask(|index| index.proof(number)))
    }

    /// The statements that have a proof made under this version of the rules, in order of arrival, those after this
    /// number. 0: from the beginning. Proofs made under other rules are walked over, also while a limit is not
    /// reached.
    pub fn proofs(&self, rules: u64, after: Number, limit: usize) -> Result<Vec<Held>> {
        self.asking(|| self.list(limit, |i, f| i.proofs_under(rules, after, f)))
    }

    /// One of this device's own facts. `Error::Damaged`: there is one, and it cannot be read.
    pub fn fact(&self, space: Space, key: &[u8]) -> Result<Option<Vec<u8>>> {
        callers(space)?;
        self.together(|during| {
            let Some(at) = self.at(space, key)? else { return Ok(Some(None)) };
            Ok(self.told(during, self.reader.fact(at, space, key))?.map(Some))
        })
    }

    /// The keys of a space from `from` on, in order.
    pub fn facts(&self, space: Space, from: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        callers(space)?;
        self.keys(space, from, limit)
    }

    pub(super) fn keys(&self, space: Space, from: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        self.asking(|| self.list(limit, |i, f| i.facts(space, from, &mut |key, _| f(key.to_vec()))))
    }

    /// How many segments of statements there are. All but the last can be tidied.
    pub fn segments(&self) -> u32 {
        self.no_changes().log.segments()
    }

    /// How much of a segment of statements is needed. This reads the segment.
    pub fn usage(&self, segment: u32) -> Result<Usage> {
        let w = self.no_changes();
        self.told(During::Nothing, w.log.usage(segment))?.ok_or(Error::Stopped)
    }

    /// How much of this device's own facts is needed. This reads all of them.
    pub fn usage_facts(&self) -> Result<Usage> {
        let w = self.no_changes();
        self.told(During::Nothing, w.log.usage_facts())?.ok_or(Error::Stopped)
    }
}
