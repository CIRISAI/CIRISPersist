//! Tidying: getting back the room of what is overwritten.
use super::{
    chain::{self, Chain, Header, Kind, New, HEADER},
    record::{self, Body, What},
    scan::Item,
    Current, Log,
};
use crate::{
    files::{File, Files},
    index::{Commit, Fact},
    types::{At, Number, Position},
    Error, Result,
};

const CHUNK: usize = 1 << 20;

/// How much of a part of the log is still needed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Bytes in files.
    pub whole: u64,
    /// Bytes that tidying would leave.
    pub live: u64,
}

impl<F: Files> Log<F> {
    /// How many segments of statements there are. All but the last can be tidied.
    pub fn segments(&self) -> u32 {
        self.statements.last
    }

    /// How much of a segment of statements is needed. This reads the segment.
    pub fn usage(&self, segment: u32) -> Result<Usage> {
        let mut u = Usage { live: HEADER.into(), whole: 0 };
        u.live += self.rewrite(segment, 0, &mut |b| Ok(b.len()))?.1;
        u.whole = self.statements.end_of(&*self.statements.segment(segment)?).into();
        Ok(u)
    }

    /// Write a segment of statements anew without the room of erased bodies, and delete the old one.
    /// The commit says what moved. `None`: there is nothing to gain.
    ///
    /// `safe` is the position the index has **flushed**: the segment must lie before it, or the index would
    /// begin after a power cut in the middle of a segment that is no longer the same. A segment with damage
    /// in it is left as it is (`Error::Damaged`), for nobody can say what was there.
    pub fn tidy(&mut self, segment: u32, safe: Position) -> Result<Option<Commit>> {
        self.ready()?;
        if segment == 0 || segment >= self.statements.last || segment >= safe.segment {
            return Err(Error::Invalid("tidying a segment that is still in use"));
        }
        let u = self.usage(segment)?;
        if u.live >= u.whole {
            return Ok(None);
        }
        let moved = self.tidy_now(segment);
        let moved = self.or_stop(moved)?;
        Ok(Some(Commit { moved, ..self.commit() }))
    }

    fn tidy_now(&mut self, segment: u32) -> Result<Vec<(Number, At)>> {
        let old = self.statements.segment(segment)?;
        let damaged = || Error::Damaged { file: old.name.clone(), at: 0 };
        let header = old.header.ok_or_else(damaged)?;
        let generation = header.generation.checked_add(1).ok_or(Error::Full)?;
        let note = |what| [New { what, body: &[], reserve: 0 }];
        self.statements.append(&note(What::TidyBegin { segment, generation }))?;

        let name = Chain::<F>::name(Kind::Statements, segment, generation);
        let file = self.files.open(&name, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
        file.truncate(0)?;
        file.write_at(&Header { generation, ..header }.encode(), 0)?;
        let mut at = u64::from(HEADER);
        let (moved, _) = self.rewrite(segment, CHUNK, &mut |b| {
            file.write_at(b, at)?;
            at += b.len() as u64;
            Ok(b.len())
        })?;
        file.sync()?;
        drop((file, old));

        self.statements.append(&note(What::TidyDone { segment, generation }))?;
        self.drop_generation(segment, header.generation)?;
        Ok(moved)
    }

    /// Remove one of a segment's two files.
    pub(super) fn drop_generation(&self, segment: u32, generation: u32) -> Result<()> {
        self.statements.close(segment);
        chain::remove(&*self.files, &Chain::<F>::name(Kind::Statements, segment, generation))
    }

    /// Encode a segment as it would be tidied and give it to `out` in parts of about `chunk` bytes.
    /// Where every statement is then, and how many bytes `out` counted.
    fn rewrite(
        &self,
        segment: u32,
        chunk: usize,
        out: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<(Vec<(Number, At)>, u64)> {
        let s = self.statements.segment(segment)?;
        let seal = self.statements.seal(segment);
        let mut scan = self.statements.scan(&s, HEADER);
        let (mut b, mut places, mut written, mut counted) = (vec![], vec![], u64::from(HEADER), 0);
        let (mut start, mut records) = (HEADER, 0);
        while let Some(item) = scan.next()? {
            let damaged = |at: u32| Error::Damaged { file: s.name.clone(), at: at.into() };
            let (h, body) = match item {
                Item::Record(h, body) => (h, body),
                // a record without a sound head that was erased
                Item::Garbage { zero: true, .. } => continue,
                Item::Garbage { from, .. } => return Err(damaged(from)),
            };
            let offset = u32::try_from(written + b.len() as u64).map_err(|_| damaged(h.at.offset))?;
            match (&h.what, body) {
                (_, Body::Damaged) | (_, Body::Erased(None)) => return Err(damaged(h.at.offset)),
                (What::Statement { number, .. }, Body::Whole(body)) => {
                    places.push((*number, record::encode(&mut b, seal, offset, &h.what, &body, h.area())));
                    records += 1;
                }
                (What::Statement { number, .. }, Body::Erased(Some(kept))) => {
                    places.push((*number, record::encode_erased(&mut b, seal, offset, &h.what, &kept)));
                    records += 1;
                }
                (What::Erase { .. }, _) => {
                    // the index needs to know of it; what it overwrote is long done
                    record::encode(&mut b, seal, offset, &h.what, &record::encode_targets(&[]), 0);
                    records += 1;
                }
                (What::End { next, .. }, _) if records > 0 => {
                    let end = What::End { start, records, next: *next };
                    record::encode(&mut b, seal, offset, &end, &[], 0);
                    (start, records) = ((written + b.len() as u64) as u32, 0);
                }
                _ => {}
            }
            if b.len() >= chunk {
                written += b.len() as u64;
                counted += out(&b)? as u64;
                b.clear();
            }
        }
        counted += out(&b)? as u64;
        Ok((places, counted))
    }

    /// Where every statement of a segment is.
    pub(super) fn places(&self, segment: u32) -> Result<Vec<(Number, At)>> {
        let s = self.statements.segment(segment)?;
        let mut scan = self.statements.scan(&s, HEADER);
        let mut places = vec![];
        while let Some(item) = scan.next()? {
            if let Item::Record(h, _) = item {
                if let What::Statement { number, .. } = h.what {
                    places.push((number, h.at));
                }
            }
        }
        Ok(places)
    }

    /// How much of the own facts is needed. This reads all of them.
    pub fn usage_facts(&self) -> Result<Usage> {
        let mut u = Usage::default();
        for n in self.own.first..=self.own.last {
            let s = self.own.segment(n)?;
            u.whole += u64::from(self.own.end_of(&s));
            let mut scan = self.own.scan(&s, HEADER);
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(h, Body::Whole(_)) if matches!(h.what, What::Put { .. }) => {
                        u.live += u64::from(h.at.len);
                    }
                    _ => {}
                }
            }
        }
        Ok(u)
    }

    /// One step of tidying the own facts, from the oldest segment on. Segments in which nothing is needed
    /// are deleted, as far as the index has **flushed** what came after them (`safe`, its second position);
    /// then the facts still needed of the first one left are written again at the end. `None`: there is
    /// nothing to do before the index has flushed, or nothing at all.
    ///
    /// Each step writes a segment's facts again also if all are needed, so ask [`Log::usage_facts`] first,
    /// and go on until enough is gained.
    ///
    /// A damaged record stops this with `Error::Damaged`, for it may have been a fact that is needed. With
    /// `give_up_damaged` it is deleted with its segment.
    pub fn tidy_facts(&mut self, safe: Position, current: Current, give_up_damaged: bool) -> Result<Option<Commit>> {
        self.ready()?;
        let mut first = self.own.first;
        let mut live = vec![];
        while first < self.own.last {
            live = self.live(first, current, give_up_damaged)?;
            if !live.is_empty() || first >= safe.segment {
                break;
            }
            first += 1;
        }
        if first > self.own.first {
            let dropped = self.own.drop_before(first);
            self.or_stop(dropped)?;
        }
        if live.is_empty() {
            return Ok(None);
        }
        let new: Vec<_> = live
            .iter()
            .map(|(what, at, body)| {
                let mut what = what.clone();
                if let What::Put { old, .. } = &mut what {
                    *old = Some(*at);
                }
                New { what, body, reserve: 0 }
            })
            .collect();
        let old: Vec<_> = live
            .iter()
            .filter_map(|(what, at, _)| match what {
                What::Put { space, key, .. } => Some((*space, key, *at)),
                _ => None,
            })
            .collect();
        let at = self.own.append(&new).and_then(|at| self.wipe_facts(&old).map(|()| at));
        let at = self.or_stop(at)?;
        let facts = old.iter().zip(at).map(|((space, key, _), at)| Fact::Put(*space, key.to_vec(), at));
        Ok(Some(Commit { facts: facts.collect(), ..self.commit() }))
    }

    /// The facts of a segment that are needed.
    fn live(&self, segment: u32, current: Current, give_up_damaged: bool) -> Result<Vec<(What, At, Vec<u8>)>> {
        let s = self.own.segment(segment)?;
        let mut scan = self.own.scan(&s, HEADER);
        let mut live = vec![];
        while let Some(item) = scan.next()? {
            let bad = match item {
                Item::Garbage { zero: true, .. } => continue,
                Item::Garbage { from, .. } => from,
                Item::Record(h, body) => {
                    let What::Put { space, key, .. } = &h.what else { continue };
                    let now = current(*space, key)?;
                    match body {
                        Body::Erased(_) => continue,
                        // its mark is damaged, not the fact
                        Body::Damaged if now != Some(h.at) => continue,
                        Body::Damaged => h.at.offset,
                        Body::Whole(_) if now != Some(h.at) => {
                            return Err(Error::Invalid("the index does not know a fact of the log"));
                        }
                        Body::Whole(b) => {
                            live.push((h.what, h.at, b));
                            continue;
                        }
                    }
                }
            };
            if !give_up_damaged {
                return Err(Error::Damaged { file: s.name.clone(), at: bad.into() });
            }
        }
        Ok(live)
    }
}
