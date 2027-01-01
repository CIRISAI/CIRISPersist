//! Reading the log for the index.
use super::{
    chain::{Chain, Kind, HEADER},
    record::{self, Body, Head, Mark, What},
    scan::Item,
    shared, Between, Damage, Harm, Log, Neighbour, LOOSE, PIECES,
};
use crate::{
    files::Files,
    index::{Commit, Fact},
    types::{At, Entry, Id, Number, Position, Reading, Rule, Space},
    Error, Result,
};
use std::collections::HashMap;

impl<F: Files> Log<F> {
    /// Give `tell` every commit after the positions `from`, statements first, then own facts, and say
    /// what is damaged on the way.
    ///
    /// Where the record of an erasure is damaged, the statements it overwrote say that their row is erased,
    /// and the index is told at the place of the damage. For that the log is read from its beginning once.
    ///
    /// A damaged statement whose head is sound is told of, with nothing read from it: reading it says
    /// "damaged", an erasure of its row reaches what is left of its text, and the caller takes it anew when
    /// somebody sends it again. A damaged fact is told of too, so that reading it says "damaged" and not
    /// "there is none". Where not even the head is sound nobody can say what was there. No index has its place, so no
    /// erasure would ever reach it: it is written over before this returns.
    ///
    /// `tell` is given an erasure, or that a fact was replaced or deleted, only when the text is in no file any more. Mostly the open saw to
    /// that. Where it could not read the last commit this does it.
    pub fn walk(
        &self,
        from: (Position, Position),
        rule: &dyn Rule,
        tell: &mut dyn FnMut(Commit) -> Result<()>,
    ) -> Result<Vec<Damage>> {
        self.go(true, from, rule, tell)
    }

    /// The same, and nothing is written: what cannot be read stays as it is, and so does what a cut left of an erasure.
    /// For whoever only looks, or has something to write down before [`Log::walk`] writes over what says that something
    /// is lost. It tells the same, **also of an erasure that is not done yet**: the text can be in a file still.
    pub fn look_through(
        &self,
        from: (Position, Position),
        rule: &dyn Rule,
        tell: &mut dyn FnMut(Commit) -> Result<()>,
    ) -> Result<Vec<Damage>> {
        self.go(false, from, rule, tell)
    }

    fn go(
        &self,
        mend: bool,
        from: (Position, Position),
        rule: &dyn Rule,
        tell: &mut dyn FnMut(Commit) -> Result<()>,
    ) -> Result<Vec<Damage>> {
        let mut damaged = self.found.clone();
        let (covers_facts, mut told) = (from.1, from);
        self.walk_chain(mend, &self.statements, from.0, rule, &mut damaged, &mut |c, covers| {
            told.0 = covers;
            tell(Commit { covers, covers_facts, ..c })
        })?;
        let covers = self.statements.end();
        self.walk_chain(mend, &self.own, from.1, rule, &mut damaged, &mut |c, covers_facts| {
            told.1 = covers_facts;
            tell(Commit { covers, covers_facts, ..c })
        })?;
        // the log may end after the last commit: in a segment that is still empty, or one with damage
        if told != self.covers() {
            tell(Commit { covers, covers_facts: self.own.end(), ..Commit::default() })?;
        }
        Ok(damaged)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_chain(
        &self,
        mend: bool,
        chain: &Chain<F>,
        from: Position,
        rule: &dyn Rule,
        damaged: &mut Vec<Damage>,
        tell: &mut dyn FnMut(Commit, Position) -> Result<()>,
    ) -> Result<()> {
        let from = if from.segment == 0 { Position { segment: chain.first, offset: HEADER } } else { from };
        if from.segment < chain.first || from > chain.end() {
            return Err(Error::Invalid("a walk from a place that is not in the log"));
        }
        // the segment before, unless it was tidied: how long it is
        let mut before: Option<(String, u32)> = None;
        // A record that cannot be read may have said that a segment was tidied. So after damage the index is
        // told once more where everything is that it had already.
        let (mut damage, mut told_again) = (false, false);
        // Or that a row was erased. Then its statements say so and nothing after them does. After the first
        // damage: the rows of which that is so up to here. A walk over all of the log knows it from its beginning.
        let all = chain.kind == Kind::Statements && from == Position { segment: chain.first, offset: HEADER };
        let mut unsaid = all.then(Unsaid::default);
        // nothing before `from` is read, but its files have to be there
        for n in chain.first..from.segment {
            match chain.segment(n) {
                Err(Error::Damaged { file, at }) => damaged.push(Damage::of(Harm::Segment, file, at, 0)),
                // a look that failed is no answer
                s => _ = s?,
            }
        }
        // What the last commit asks for beside itself was done by the open, and what one before it asks for when the next was written. Only if the
        // open could not read the last one this does it too, and holds back until then what it has to tell.
        let mut told = Telling { tell, held: vec![], holds: chain.unread };
        let (mut asks, mut ended) = (vec![], false);
        // What no fact is any more. Mostly the index does not have it, so it goes along with the next one that is told.
        let mut over = vec![];
        // Those of them for which nothing newer has come yet.
        let mut last_words = LastWords::default();
        let mut near = Near { last: None, open: damaged.len() };
        for n in from.segment..=chain.last {
            let s = match chain.segment(n) {
                Err(Error::Damaged { file, at }) => {
                    damaged.push(near.of(Harm::Segment, file, at, 0));
                    (before, damage) = (None, true);
                    continue;
                }
                s => s?,
            };
            if let (Some((file, size)), Some(h)) = (before.take(), s.header) {
                if size < h.previous_end {
                    let len = u64::from(h.previous_end - size);
                    damage = true;
                    // the open that found it said it already, and not what is next to it: it is among what was there before this walk
                    near.forget(damaged, |d| d.kind == Harm::End && d.file == file);
                    damaged.push(near.of(Harm::End, file, size.into(), len));
                }
            }
            let size = chain.end_of(&s)?;
            before = s.header.filter(|h| h.generation == 0).map(|_| (s.name.clone(), size));
            if s.header.is_none() {
                damaged.push(near.of(Harm::Header, s.name.clone(), 0, HEADER.into()));
            }
            let start = if n == from.segment { from.offset } else { HEADER };
            if start > HEADER {
                // what is nearest to that header is not read
                near.open = damaged.len();
            }
            let mut scan = chain.scan(&s, start)?;
            let (mut c, mut some, mut end) = (Commit::default(), false, start);
            let mut holes = vec![];
            while let Some(item) = scan.next()? {
                let seen = match &item {
                    Item::Record(Head { what: What::Statement { number, first_held, .. }, .. }, _) => {
                        Some(Neighbour { number: *number, first_held: Some(*first_held) })
                    }
                    // 1: nothing had a number yet, or a program wrote it that did not say so
                    Item::Record(Head { what: What::End { next, .. }, .. }, _)
                        if chain.kind == Kind::Own && *next > 1 =>
                    {
                        Some(Neighbour { number: *next, first_held: None })
                    }
                    _ => None,
                };
                if seen.is_some() {
                    near.meets(damaged, seen);
                }
                if let Item::Garbage { from, .. } = &item {
                    // an open that wrote over it said it already
                    near.forget(damaged, |d| (d.kind, d.at) == (Harm::Hole, u64::from(*from)) && d.file == s.name);
                }
                let mut note = |kind, at: u32, to: u32, statement| {
                    let len = u64::from(to.saturating_sub(at));
                    damaged.push(Damage { statement, ..near.of(kind, s.name.clone(), at.into(), len) });
                };
                let (h, body) = match item {
                    Item::Record(h, body) => (h, body),
                    Item::Garbage { from, to, .. } => {
                        note(Harm::Hole, from, to, None);
                        // one that was written over before is so once more: the sync behind that may have failed
                        holes.push((from, to));
                        (end, damage) = (to, true);
                        continue;
                    }
                };
                if std::mem::take(&mut damage) && chain.kind == Kind::Statements {
                    if !std::mem::replace(&mut told_again, true) {
                        c.moved.extend(self.tidied_before(chain, from.segment)?);
                    }
                    let here = Position { segment: n, offset: h.at.offset };
                    let mut before = match unsaid.replace(Unsaid::default()) {
                        Some(before) => before,
                        None => self.unsaid(here, mend)?,
                    };
                    let numbers: Vec<_> = before.take().into_iter().map(|(number, _)| number).collect();
                    if !numbers.is_empty() {
                        // now, for a voice that comes after this is a new one
                        c.erased_voices.extend(numbers);
                        told.tell(std::mem::take(&mut c), here)?;
                        some = false;
                    }
                }
                if let Some(unsaid) = &mut unsaid {
                    unsaid.note(&h, &body);
                }
                match h.what {
                    _ if !chain.unread => {}
                    What::End { .. } => ended = true,
                    // an open may have written this one once more, and then it says nothing of the commit before it
                    What::TidyDone { .. } => {}
                    _ => {
                        if std::mem::take(&mut ended) {
                            asks.clear();
                            told.all()?;
                        }
                        // of no other is the body asked for
                        asks.push((h.clone(), if h.what.is_erasure() { body.clone() } else { Body::Damaged }));
                    }
                }
                let (at, to) = (h.at, h.at.offset + h.at.len);
                // Each of these is alone in its commit. If the end record before or after it is damaged, it
                // is told of alone all the same: the index takes a commit's entries before what it erases.
                let alone = h.what.is_erasure() || matches!(h.what, What::TidyDone { .. });
                if some
                    && (alone
                        || !(c.erased.is_empty() && c.erased_voices.is_empty()) && !matches!(h.what, What::End { .. }))
                {
                    told.tell(std::mem::take(&mut c), Position { segment: n, offset: end })?;
                }
                some = true;
                end = to;
                match h.what {
                    What::Statement { number, first_held, statement, row } => {
                        let reading = match body {
                            Body::Whole(b) => rule.read(&b),
                            Body::Erased(kept) => kept.and_then(|b| record::decode_reading(&b)).unwrap_or_else(|| {
                                note(Harm::Record, at.offset, to, Some(statement));
                                Reading::default()
                            }),
                            // told of all the same: an erasure of its row has to reach what is left of it
                            Body::Damaged => {
                                note(Harm::Record, at.offset, to, Some(statement));
                                Reading::default()
                            }
                        };
                        c.entries.push(Entry { number, statement, row, first_held, at, reading });
                    }
                    What::Put { space, key, .. } => {
                        if body == Body::Damaged {
                            let d = near.of(Harm::Record, s.name.clone(), at.offset.into(), at.len.into());
                            damaged.push(Damage { fact: Some((space, key.clone())), ..d });
                        }
                        // One that was overwritten had something newer behind it, and what is older than both does not count
                        // any more, also if that newer one is lost and the older one is still to be overwritten.
                        if matches!(body, Body::Erased(_)) {
                            last_words.came(space, &key);
                            last_words.0.insert((space, key.clone()), (at, near.last));
                            over.push(Fact::Deleted(space, key));
                        } else {
                            last_words.came(space, &key);
                            c.facts.append(&mut over);
                            c.facts.push(Fact::Put(space, key, at));
                        }
                    }
                    What::Delete { space, key, .. } => {
                        last_words.came(space, &key);
                        c.facts.append(&mut over);
                        c.facts.push(Fact::Deleted(space, key));
                    }
                    What::Erase { row } => c.erased.push(row),
                    What::EraseVoice { number, .. } => c.erased_voices.push(number),
                    What::TidyDone { segment, .. } => {
                        // a walk that went through that segment has told of the new places already
                        if from.segment > segment {
                            c.moved.extend(self.places(segment)?);
                        }
                    }
                    What::Blank | What::Other(_) => note(Harm::Unknown, at.offset, to, None),
                    What::End { .. } => {
                        told.tell(std::mem::take(&mut c), Position { segment: n, offset: to })?;
                        some = false;
                    }
                }
                near.last = seen.or(near.last);
            }
            if mend {
                chain.fill(&s, &holes, &scan.left)?;
            }
            if some {
                told.tell(c, Position { segment: n, offset: end })?;
            }
            if let Some(h) = s.header.filter(|h| h.generation > 0 && h.end > size) {
                damage = true;
                let len = u64::from(h.end - size);
                damaged.push(near.of(Harm::End, s.name.clone(), size.into(), len));
            }
        }
        if mend {
            self.finish(&asks, rule, &mut |lost| {
                let is_new = |d: &&Damage| !damaged.iter().any(|t| (&t.file, t.at, t.kind) == (&d.file, d.at, d.kind));
                let new: Vec<_> = lost.iter().filter(is_new).cloned().collect();
                damaged.extend(new);
                Ok(())
            })?;
        }
        told.all()?;
        // The record of the last erasure may have been cut off damaged, and the power gone while it was written once more.
        let numbers: Vec<_> = unsaid.filter(|_| all).map(|mut u| u.take()).unwrap_or_default();
        if !numbers.is_empty() {
            let erased_voices = numbers.into_iter().map(|(number, _)| number).collect();
            tell(Commit { erased_voices, ..Commit::default() }, chain.end())?;
        }
        damaged.extend(last_words.left());
        if !over.is_empty() {
            tell(Commit { facts: over, ..Commit::default() }, chain.end())?;
        }
        Ok(())
    }

    /// Where every statement is in the tidied segments before this one.
    fn tidied_before(&self, chain: &Chain<F>, segment: u32) -> Result<Vec<(Number, At)>> {
        let mut places = vec![];
        for n in (chain.first..segment).filter(|_| chain.kind == Kind::Statements) {
            match chain.segment(n) {
                Ok(s) if s.header.is_none_or(|h| h.generation > 0) => places.extend(self.places(n)?),
                Ok(_) | Err(Error::Damaged { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(places)
    }

    /// The voices that are erased, as they say themselves before `to`, without a record of that before `to`. This reads
    /// all of the log up to there.
    pub(super) fn unsaid(&self, to: Position, mend: bool) -> Result<Unsaid> {
        let mut unsaid = Unsaid::default();
        for n in self.statements.first..=to.segment {
            let s = match self.statements.segment(n) {
                Err(Error::Damaged { .. }) => continue,
                s => s?,
            };
            let mut scan = self.statements.scan(&s, HEADER)?;
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(h, _) if n == to.segment && h.at.offset >= to.offset => break,
                    Item::Record(h, body) => unsaid.note(&h, &body),
                    Item::Garbage { .. } => {}
                }
            }
            if mend {
                self.statements.fill(&s, &[], &scan.left)?;
            }
        }
        Ok(unsaid)
    }
}

/// Whom a walk tells, and what it holds back.
struct Telling<'a> {
    tell: &'a mut dyn FnMut(Commit, Position) -> Result<()>,
    held: Vec<(Commit, Position)>,
    holds: bool,
}

impl Telling<'_> {
    fn tell(&mut self, c: Commit, covers: Position) -> Result<()> {
        if self.holds {
            self.held.push((c, covers));
            return Ok(());
        }
        (self.tell)(c, covers)
    }

    /// What is held back is done.
    fn all(&mut self) -> Result<()> {
        self.held.drain(..).try_for_each(|(c, covers)| (self.tell)(c, covers))
    }
}

/// The facts that were overwritten, until something newer comes for their keys: where, and what stands before that.
#[derive(Default)]
struct LastWords(HashMap<(Space, Vec<u8>), (At, Option<Neighbour>)>);

impl LastWords {
    fn came(&mut self, space: Space, key: &[u8]) {
        self.0.remove(&(space, key.to_vec()));
        if space == PIECES {
            // the record of a piece says too that its file is no loose one any more
            self.0.remove(&(LOOSE, key.to_vec()));
        }
    }

    /// Those for which nothing newer came, in the order of the log.
    fn left(self) -> Vec<Damage> {
        let of = |(fact, (at, before)): (_, (At, _))| {
            let d = Damage::of(Harm::LastWord, shared::name(Kind::Own, at.segment, 0), at.offset.into(), at.len.into());
            Damage { fact: Some(fact), between: Between { before, after: None }, ..d }
        };
        let mut all: Vec<_> = self.0.into_iter().map(of).collect();
        // A comb sort: std's costs 4 KB of code here, and mostly there is nothing to sort.
        let (mut gap, mut swapped) = (all.len(), true);
        while gap > 1 || swapped {
            (gap, swapped) = ((gap * 10 / 13).max(1), false);
            for i in gap..all.len() {
                let is_after = match (all.get(i - gap), all.get(i)) {
                    (Some(a), Some(b)) => (&a.file, a.at) > (&b.file, b.at),
                    _ => false,
                };
                if is_after {
                    all.swap(i - gap, i);
                    swapped = true;
                }
            }
        }
        all
    }
}

/// What stands sound next to a damage.
struct Near {
    last: Option<Neighbour>,
    /// From here on in the list no damage has met what is behind it.
    open: usize,
}

impl Near {
    fn of(&self, kind: Harm, file: String, at: u64, len: u64) -> Damage {
        let between = Between { before: self.last, after: None };
        Damage { between, ..Damage::of(kind, file, at, len) }
    }

    fn meets(&mut self, damaged: &mut [Damage], next: Option<Neighbour>) {
        damaged.iter_mut().skip(self.open).for_each(|d| d.between.after = next);
        self.open = damaged.len();
    }

    /// This is told of once more now, with what is next to it.
    fn forget(&mut self, damaged: &mut Vec<Damage>, is_it: impl Fn(&Damage) -> bool) {
        if let Some(i) = damaged.iter().position(is_it) {
            damaged.remove(i);
            self.open -= usize::from(i < self.open);
        }
    }
}

/// Voices that were overwritten and no record says so, by their rows; `false`: it cannot be read, and its mark is
/// damaged too, so nobody knows. Then "erased" holds if another voice of its row was.
#[derive(Default)]
pub(super) struct Unsaid(HashMap<Id, Vec<(Number, bool)>>);

impl Unsaid {
    /// An index made from the log holds each erased statement here until its record comes. So with no more room than it takes: most rows
    /// have one voice.
    fn add(&mut self, row: Id, voice: (Number, bool)) {
        let voices = self.0.entry(row).or_default();
        if voices.is_empty() {
            voices.reserve_exact(1);
        }
        voices.push(voice);
    }

    fn note(&mut self, h: &Head, body: &Body) {
        match (&h.what, body, h.mark) {
            (What::Statement { row, number, .. }, Body::Erased(_), _) => {
                self.add(*row, (*number, true));
            }
            (What::Statement { row, number, .. }, Body::Damaged, Mark::Unsound) => {
                self.add(*row, (*number, false));
            }
            (What::Erase { row }, ..) => _ = self.0.remove(row),
            (What::EraseVoice { row, number }, ..) => {
                if let Some(voices) = self.0.get_mut(row) {
                    voices.retain(|v| v.0 != *number);
                    if voices.is_empty() {
                        self.0.remove(row);
                    }
                }
            }
            _ => {}
        }
    }

    /// All of them, in order.
    pub fn take(&mut self) -> Vec<(Number, Id)> {
        let rows = std::mem::take(&mut self.0).into_iter().filter(|(_, voices)| voices.iter().any(|v| v.1));
        let mut all: Vec<_> = rows.flat_map(|(row, voices)| voices.into_iter().map(move |v| (v.0, row))).collect();
        all.sort_unstable();
        all
    }
}
