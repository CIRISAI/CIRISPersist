//! Reading the log for the index.
use super::{
    chain::{Chain, Kind, HEADER},
    record::{self, Body, Head, Mark, What},
    scan::Item,
    Damage, Log,
};
use crate::{
    files::Files,
    index::{Commit, Fact},
    types::{At, Entry, Id, Number, Position, Reading, Rule},
    Error, Result,
};
use std::collections::BTreeSet;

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
    /// "there is none". Where not even the head is sound nobody can say what was there.
    pub fn walk(
        &self,
        from: (Position, Position),
        rule: &dyn Rule,
        tell: &mut dyn FnMut(Commit) -> Result<()>,
    ) -> Result<Vec<Damage>> {
        let mut damaged = self.found.clone();
        let (covers_facts, mut told) = (from.1, from);
        self.walk_chain(&self.statements, from.0, rule, &mut damaged, &mut |c, covers| {
            told.0 = covers;
            tell(Commit { covers, covers_facts, ..c })
        })?;
        let covers = self.statements.end();
        self.walk_chain(&self.own, from.1, rule, &mut damaged, &mut |c, covers_facts| {
            told.1 = covers_facts;
            tell(Commit { covers, covers_facts, ..c })
        })?;
        // the log may end after the last commit: in a segment that is still empty, or one with damage
        if told != self.covers() {
            tell(Commit { covers, covers_facts: self.own.end(), ..Commit::default() })?;
        }
        Ok(damaged)
    }

    fn walk_chain(
        &self,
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
        // damage: the rows of which that is so up to here.
        let mut unsaid: Option<BTreeSet<Id>> = None;
        for n in from.segment..=chain.last {
            let s = match chain.segment(n) {
                Err(Error::Damaged { file, at }) => {
                    damaged.push(Damage { file, at, len: 0, statement: None });
                    (before, damage) = (None, true);
                    continue;
                }
                s => s?,
            };
            if let (Some((file, size)), Some(h)) = (before.take(), s.header) {
                if size < h.previous_end {
                    let len = u64::from(h.previous_end - size);
                    damage = true;
                    damaged.push(Damage { file, at: size.into(), len, statement: None });
                }
            }
            let size = chain.end_of(&s)?;
            before = s.header.filter(|h| h.generation == 0).map(|_| (s.name.clone(), size));
            if s.header.is_none() {
                damaged.push(Damage { file: s.name.clone(), at: 0, len: HEADER.into(), statement: None });
            }
            let start = if n == from.segment { from.offset } else { HEADER };
            let mut scan = chain.scan(&s, start)?;
            let (mut c, mut some, mut end) = (Commit::default(), false, start);
            while let Some(item) = scan.next()? {
                let mut note = |at: u32, to: u32, statement| {
                    let len = u64::from(to.saturating_sub(at));
                    damaged.push(Damage { file: s.name.clone(), at: at.into(), len, statement });
                };
                let (h, body) = match item {
                    Item::Record(h, body) => (h, body),
                    Item::Garbage { from, to, .. } => {
                        note(from, to, None);
                        (end, damage) = (to, true);
                        continue;
                    }
                };
                if std::mem::take(&mut damage) && chain.kind == Kind::Statements {
                    if !std::mem::replace(&mut told_again, true) {
                        c.moved.extend(self.tidied_before(chain, from.segment)?);
                    }
                    let here = Position { segment: n, offset: h.at.offset };
                    let rows = match unsaid.replace(BTreeSet::new()) {
                        Some(rows) => rows,
                        None => self.unsaid(here)?,
                    };
                    if !rows.is_empty() {
                        // now, for a voice that comes after this is a new one
                        c.erased.extend(rows);
                        tell(std::mem::take(&mut c), here)?;
                        some = false;
                    }
                }
                if let Some(rows) = &mut unsaid {
                    note_erased(rows, &h, &body);
                }
                let (at, to) = (h.at, h.at.offset + h.at.len);
                // Each of these is alone in its commit. If the end record before or after it is damaged, it
                // is told of alone all the same: the index takes a commit's entries before what it erases.
                let alone = matches!(h.what, What::Erase { .. } | What::TidyDone { .. });
                if some && (alone || !c.erased.is_empty() && !matches!(h.what, What::End { .. })) {
                    tell(std::mem::take(&mut c), Position { segment: n, offset: end })?;
                }
                some = true;
                end = to;
                match h.what {
                    What::Statement { number, first_held, statement, row } => {
                        let reading = match body {
                            Body::Whole(b) => rule.read(&b),
                            Body::Erased(kept) => kept.and_then(|b| record::decode_reading(&b)).unwrap_or_else(|| {
                                note(at.offset, to, Some(statement));
                                Reading::default()
                            }),
                            // told of all the same: an erasure of its row has to reach what is left of it
                            Body::Damaged => {
                                note(at.offset, to, Some(statement));
                                Reading::default()
                            }
                        };
                        c.entries.push(Entry { number, statement, row, first_held, at, reading });
                    }
                    What::Put { space, key, .. } => {
                        if body == Body::Damaged {
                            note(at.offset, to, None);
                        }
                        if !matches!(body, Body::Erased(_)) {
                            c.facts.push(Fact::Put(space, key, at));
                        }
                    }
                    What::Delete { space, key, .. } => c.facts.push(Fact::Deleted(space, key)),
                    What::Erase { row } => c.erased.push(row),
                    What::TidyDone { segment, .. } => {
                        // a walk that went through that segment has told of the new places already
                        if from.segment > segment {
                            c.moved.extend(self.places(segment)?);
                        }
                    }
                    What::End { .. } => {
                        tell(std::mem::take(&mut c), Position { segment: n, offset: to })?;
                        some = false;
                    }
                }
            }
            if some {
                tell(c, Position { segment: n, offset: end })?;
            }
            if let Some(h) = s.header.filter(|h| h.generation > 0 && h.end > size) {
                damage = true;
                let len = u64::from(h.end - size);
                damaged.push(Damage { file: s.name.clone(), at: size.into(), len, statement: None });
            }
        }
        Ok(())
    }

    /// Where every statement is in the tidied segments before this one.
    fn tidied_before(&self, chain: &Chain<F>, segment: u32) -> Result<Vec<(Number, At)>> {
        let mut places = vec![];
        for n in (1..segment).filter(|_| chain.kind == Kind::Statements) {
            match chain.segment(n) {
                Ok(s) if s.header.is_none_or(|h| h.generation > 0) => places.extend(self.places(n)?),
                Ok(_) | Err(Error::Damaged { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(places)
    }

    /// The rows that are erased, as their statements before `to` say, without a record of that before `to`.
    /// This reads all of the log up to there.
    ///
    /// A voice that was not overwritten came after the erasure of its row, if there was one: the index has long been
    /// told of that, and must not be told again.
    pub(super) fn unsaid(&self, to: Position) -> Result<BTreeSet<Id>> {
        let mut rows = BTreeSet::new();
        for n in self.statements.first..=to.segment {
            let s = match self.statements.segment(n) {
                Err(Error::Damaged { .. }) => continue,
                s => s?,
            };
            let mut scan = self.statements.scan(&s, HEADER)?;
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(h, _) if n == to.segment && h.at.offset >= to.offset => break,
                    Item::Record(h, body) => note_erased(&mut rows, &h, &body),
                    Item::Garbage { .. } => {}
                }
            }
        }
        Ok(rows)
    }
}

/// A voice that is there after the erasure of its row came after it. Whole or damaged, its mark says whether it was
/// ever overwritten; if the mark is damaged too nobody knows, and then "erased" holds.
fn note_erased(rows: &mut BTreeSet<Id>, h: &Head, body: &Body) {
    match (&h.what, body, h.mark) {
        (What::Statement { row, .. }, Body::Erased(_), _) => _ = rows.insert(*row),
        (What::Statement { row, .. }, Body::Whole(_), _)
        | (What::Statement { row, .. }, _, Mark::Live)
        | (What::Erase { row }, ..) => _ = rows.remove(row),
        _ => {}
    }
}
