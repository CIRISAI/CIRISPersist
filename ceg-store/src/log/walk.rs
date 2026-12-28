//! Reading the log for the index.
use super::{
    chain::{Chain, HEADER},
    record::{self, Body, What},
    scan::Item,
    Damage, Log,
};
use crate::{
    files::Files,
    index::{Commit, Fact},
    types::{Entry, Position, Reading, Rule},
    Error, Result,
};

impl<F: Files> Log<F> {
    /// Give `tell` every commit after the positions `from`, statements first, then own facts, and say
    /// what is damaged on the way.
    ///
    /// A damaged statement is left out: it is missing until somebody sends it again. A damaged fact is
    /// told of, so that reading it says "damaged" and not "there is none".
    pub fn walk(
        &self,
        from: (Position, Position),
        rule: &dyn Rule,
        tell: &mut dyn FnMut(Commit) -> Result<()>,
    ) -> Result<Vec<Damage>> {
        let mut damaged = vec![];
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
        for n in from.segment..=chain.last {
            let s = match chain.segment(n) {
                Err(Error::Damaged { file, at }) => {
                    damaged.push(Damage { file, at, len: 0, statement: None });
                    before = None;
                    continue;
                }
                s => s?,
            };
            if let (Some((file, size)), Some(h)) = (before.take(), s.header) {
                if size < h.previous_end {
                    let len = u64::from(h.previous_end - size);
                    damaged.push(Damage { file, at: size.into(), len, statement: None });
                }
            }
            before = s.header.filter(|h| h.generation == 0).map(|_| (s.name.clone(), chain.end_of(&s)));
            if s.header.is_none() {
                damaged.push(Damage { file: s.name.clone(), at: 0, len: HEADER.into(), statement: None });
            }
            let start = if n == from.segment { from.offset } else { HEADER };
            let mut scan = chain.scan(&s, start);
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
                        end = to;
                        continue;
                    }
                };
                let (at, to) = (h.at, h.at.offset + h.at.len);
                // Each of these is alone in its commit. If the end record before it is damaged, what came
                // before is told of first, for the order counts.
                let alone = matches!(h.what, What::Erase { .. } | What::TidyDone { .. });
                if alone && some {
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
                            Body::Damaged => {
                                note(at.offset, to, Some(statement));
                                continue;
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
                    What::TidyBegin { .. } => {}
                    What::TidyDone { segment, .. } => {
                        // a walk that went through that segment has told of the new places already
                        if from.segment > segment {
                            c.moved = self.places(segment)?;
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
        }
        Ok(())
    }
}
