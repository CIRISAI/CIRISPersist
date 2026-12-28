//! Tidying: getting back the room of what is overwritten.
use super::{
    chain::{self, Chain, Header, Kind, New, HEADER},
    record::{self, Body, Bytes, Head, Target, What},
    scan::Item,
    shared::{name, Shared},
    Current, Damage, Log,
};
use crate::{
    files::{File, Files},
    index::{Commit, Fact},
    types::{At, Id, Number, Position},
    Error, Result,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

const CHUNK: usize = 1 << 20;

/// How much of a part of the log is still needed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Bytes in files.
    pub whole: u64,
    /// Bytes that tidying would leave.
    pub live: u64,
}

/// Where the copying of a segment is.
#[derive(Clone, Copy, Debug)]
struct Cursor {
    /// The next byte of the old file.
    from: u32,
    /// The next byte of the new one.
    to: u32,
    /// Where the commit begins in the new file that is being copied, and how many records it has.
    start: u32,
    records: u32,
}

const BEGIN: Cursor = Cursor { from: HEADER, to: HEADER, start: HEADER, records: 0 };

/// Some records as they are in the new file.
#[derive(Default)]
struct Part {
    bytes: Vec<u8>,
    moved: Vec<Moved>,
}

struct Moved {
    number: Number,
    /// Where it was in the old file, and how long its head is.
    from: u32,
    head: u32,
    to: At,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Looking whether there is anything to gain.
    Measuring,
    Copying,
    /// All of it is in the new file.
    Copied,
    /// And synced, and the new file has its header.
    Ready,
    NothingToGain,
    /// A step failed.
    Broken,
    /// The new file was removed, or the log was closed.
    Gone,
}

struct State<F: Files> {
    stage: Stage,
    at: Cursor,
    moved: Vec<Moved>,
    file: Option<Arc<F::File>>,
}

/// The new file of a segment, while it is made. Its writer and the log both have it: what is erased
/// meanwhile is overwritten in it too.
pub(super) struct Copy<F: Files> {
    segment: u32,
    header: Header,
    /// About so many bytes in a step.
    chunk: usize,
    state: Mutex<State<F>>,
}

impl<F: Files> Copy<F> {
    fn name(&self) -> String {
        name(Kind::Statements, self.segment, self.header.generation)
    }

    /// While this is held nothing is copied.
    pub fn hold(&self) -> Held<'_, F> {
        Held { copy: self, state: self.state.lock().unwrap_or_else(PoisonError::into_inner) }
    }
}

pub(super) struct Held<'a, F: Files> {
    copy: &'a Copy<F>,
    state: MutexGuard<'a, State<F>>,
}

impl<F: Files> Held<'_, F> {
    /// Overwrite what is copied of these statements, and sync.
    pub fn wipe(&self, chain: &Chain<F>, targets: &[Target]) -> Result<()> {
        let Some(file) = &self.state.file else { return Ok(()) };
        let mut some = false;
        for t in targets.iter().filter(|t| t.at.segment == self.copy.segment) {
            let i = self.state.moved.binary_search_by_key(&t.at.offset, |m| m.from);
            let Some(m) = i.ok().and_then(|i| self.state.moved.get(i)) else { continue };
            let area = m.to.len.saturating_sub(m.head) as usize;
            let kept = t.kept.get(..t.kept.len().min(area)).unwrap_or_default();
            let mut b = kept.to_vec();
            b.resize(area, 0);
            let mark = record::mark(chain.seal(m.to.segment), m.to.offset, kept);
            file.write_at(&b, u64::from(m.to.offset) + u64::from(m.head))?;
            file.write_at(&mark, u64::from(m.to.offset) + u64::from(record::MARK_AT))?;
            some = true;
        }
        match some {
            true => file.sync(),
            false => Ok(()),
        }
    }
}

/// A segment of statements that is being tidied: written anew into a file beside it, without the log. The
/// log and its readers use the old file until [`Log::finish_tidy`].
///
/// If this is dropped before that, or the power goes, the new file is removed: at the next open, or when
/// something else is tidied. What is erased meanwhile is overwritten in both files, so nothing is left of it.
pub struct Tidying<F: Files> {
    chain: Arc<Shared<F>>,
    copy: Arc<Copy<F>>,
}

impl<F: Files> Tidying<F> {
    /// The segment.
    pub fn segment(&self) -> u32 {
        self.copy.segment
    }

    /// Do the next part of the work, about 1 MiB. True: there is more to do. False: it is ready for
    /// [`Log::finish_tidy`], which may find that there was nothing to gain.
    ///
    /// The log waits for a step only if it erases something meanwhile, and not for the longest syncs.
    /// After an error give it up ([`Log::give_up_tidy`]); the log itself goes on. `Error::Damaged`: nobody
    /// can say what was there, so the segment stays as it is.
    pub fn step(&mut self) -> Result<bool> {
        let mut held = self.copy.hold();
        let stage = held.state.stage;
        if matches!(stage, Stage::Broken | Stage::Gone) {
            return Err(Error::Stopped);
        }
        if matches!(stage, Stage::Ready | Stage::NothingToGain) {
            return Ok(false);
        }
        held.state.stage = Stage::Broken;
        let next = match stage {
            Stage::Measuring => self.measure(&mut held.state)?,
            Stage::Copying => {
                let part = part(&self.chain, self.copy.segment, &mut held.state.at, self.copy.chunk)?;
                let to = held.state.at.to as u64 - part.bytes.len() as u64;
                // known before they are written: an erasure must find what is half written too
                held.state.moved.extend(part.moved);
                let file = held.state.file.clone().ok_or(Error::Stopped)?;
                file.write_at(&part.bytes, to)?;
                match at_end(&self.chain, self.copy.segment, &held.state.at)? {
                    true => Stage::Copied,
                    false => Stage::Copying,
                }
            }
            _ => {
                let file = held.state.file.clone().ok_or(Error::Stopped)?;
                // nobody waits for these syncs: an erasure may come between them, and syncs for itself
                held.state.stage = Stage::Copied;
                drop(held);
                let done = || {
                    file.sync()?;
                    // last, so that a file with a header is a whole one
                    file.write_at(&self.copy.header.encode(), 0)?;
                    file.sync()
                };
                let done = done();
                let mut held = self.copy.hold();
                if held.state.stage == Stage::Gone {
                    return Err(Error::Stopped);
                }
                held.state.stage = if done.is_ok() { Stage::Ready } else { Stage::Broken };
                return done.map(|()| false);
            }
        };
        held.state.stage = next;
        Ok(next != Stage::NothingToGain)
    }

    fn measure(&self, state: &mut State<F>) -> Result<Stage> {
        let n = self.copy.segment;
        part(&self.chain, n, &mut state.at, self.copy.chunk)?;
        if !at_end(&self.chain, n, &state.at)? {
            return Ok(Stage::Measuring);
        }
        let s = self.chain.segment(n)?;
        if state.at.to >= self.chain.end_of(&s)? {
            return Ok(Stage::NothingToGain);
        }
        // written down first: no file can be listed
        let files = &*self.chain.files;
        write_note(files, n, self.copy.header.generation)?;
        let file = files.open(&self.copy.name(), true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
        file.truncate(0)?;
        // no header yet, but longer than one: whoever sees this file sees that it is not whole
        file.write_at(&vec![0; HEADER as usize], 0)?;
        (state.file, state.at) = (Some(Arc::new(file)), BEGIN);
        Ok(Stage::Copying)
    }
}

/// Is all of the old file read?
fn at_end<F: Files>(chain: &Shared<F>, segment: u32, at: &Cursor) -> Result<bool> {
    Ok(at.from >= chain.end_of(&*chain.segment(segment)?)?)
}

/// Encode the next records of a segment as they are after tidying, about `most` bytes read or written.
fn part<F: Files>(chain: &Shared<F>, segment: u32, at: &mut Cursor, most: usize) -> Result<Part> {
    let s = chain.segment(segment)?;
    let seal = chain.seal(segment);
    // a new one each time: what the last one had read may be overwritten since
    let mut scan = chain.scan(&s, at.from)?;
    let begun = at.from;
    let mut part = Part::default();
    let b = &mut part.bytes;
    while b.len() < most && ((at.from - begun) as usize) < most {
        let Some(item) = scan.next()? else { break };
        let damaged = |at: u32| Error::Damaged { file: s.name.clone(), at: at.into() };
        let (h, body) = match item {
            Item::Record(h, body) => (h, body),
            // a record without a sound head that was erased
            Item::Garbage { zero: true, to, .. } => {
                at.from = to;
                continue;
            }
            Item::Garbage { from, .. } => return Err(damaged(from)),
        };
        at.from = h.at.offset + h.at.len;
        let was = b.len();
        match (&h.what, body) {
            (_, Body::Damaged) | (_, Body::Erased(None)) => return Err(damaged(h.at.offset)),
            (What::Statement { number, .. }, body) => {
                let to = match body {
                    Body::Erased(Some(kept)) => record::encode_erased(b, seal, at.to, &h.what, &kept),
                    // with all its room, so that it can be overwritten as it is
                    Body::Whole(body) => record::encode(b, seal, at.to, &h.what, &body, h.area()),
                    _ => return Err(damaged(h.at.offset)),
                };
                part.moved.push(Moved { number: *number, from: h.at.offset, head: h.head_len, to });
                at.records += 1;
            }
            (What::Erase { .. }, _) => {
                // the index needs to know of it; what it overwrote is long done
                record::encode(b, seal, at.to, &h.what, &record::encode_targets(&[]), 0);
                at.records += 1;
            }
            (What::End { next, .. }, _) if at.records > 0 => {
                let end = What::End { start: at.start, records: at.records, next: *next };
                record::encode(b, seal, at.to, &end, &[], 0);
                at.records = 0;
            }
            _ => {}
        }
        let more = u32::try_from(b.len() - was).ok().and_then(|n| at.to.checked_add(n));
        at.to = more.ok_or_else(|| damaged(h.at.offset))?;
        if at.records == 0 {
            at.start = at.to;
        }
    }
    Ok(part)
}

const NOTE: &str = "tidying";
const NOTE_MAGIC: [u8; 8] = *b"cegtidy1";

/// Write down which new file is being made, twice, in two sectors. Whichever is read after a power cut in
/// this, the old or the new: no file has been begun yet.
fn write_note<F: Files>(files: &F, segment: u32, generation: u32) -> Result<()> {
    let mut b = NOTE_MAGIC.to_vec();
    b.extend(segment.to_le_bytes());
    b.extend(generation.to_le_bytes());
    b.extend(crc32fast::hash(&b).to_le_bytes());
    let mut both = b.clone();
    both.resize(512, 0);
    both.extend(b);
    let f = files.open(NOTE, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
    f.write_at(&both, 0)?;
    f.sync()
}

/// What the files say about the last tidying, before the log is read.
#[derive(Default)]
pub(super) struct Last {
    /// The segment and the generation of its new file, if there was a tidying. Whether it was finished is
    /// another question: [`Log::settle_copy`].
    pub copy: Option<(u32, u32)>,
    /// Other segments with two files, which cannot be: also these are settled.
    pub others: Vec<(u32, u32)>,
    /// The note has to be written again.
    pub mend: bool,
    /// What the open has to tell of.
    pub damage: Vec<Damage>,
}

/// Read the note. Without a sound copy of it the segments themselves are asked, up to a gap after `hint`.
pub(super) fn read_last<F: Files>(files: &F, hint: u32) -> Result<Last> {
    let (mut sound, mut size, mut something) = (vec![], 0, false);
    if let Some(f) = files.open(NOTE, false)? {
        size = f.size()?;
        for at in [0, 512] {
            for _ in 0..2 {
                let mut b = [0; 20];
                let n = f.read_at(&mut b, at)?;
                something |= b != [0; 20];
                let mut r = Bytes(b.get(..n).unwrap_or_default());
                let mut note = || {
                    let magic = r.array()? == NOTE_MAGIC;
                    let (segment, generation, crc) = (r.u32()?, r.u32()?, r.u32()?);
                    (magic && crc == crc32fast::hash(&b[..16]) && generation > 0).then_some((segment, generation))
                };
                if let Some(note) = note() {
                    sound.push(note);
                    break;
                }
            }
        }
    }
    if let Some(copy) = sound.first() {
        return Ok(Last { copy: Some(*copy), mend: sound.len() < 2, ..Last::default() });
    }
    let (mut two, mut tidied) = (vec![], None);
    let (mut n, mut last) = (1, hint);
    while n <= last.saturating_add(chain::GAP) {
        let (there, new, generation) = two_files(files, n)?;
        if there {
            last = last.max(n);
        }
        two.extend(new.map(|generation| (n, generation)));
        tidied = generation.filter(|g| *g > 0).map(|g| (n, g)).or(tidied);
        n = n.checked_add(1).ok_or(Error::Full)?;
    }
    // A power cut while the first note is written leaves none. But then there is no second file either: that
    // is made after the note is safe, so two files without one are damage. With one file each nothing is
    // missing, and the note is written again.
    let (mend, told) = (something || tidied.is_some() || !two.is_empty(), !two.is_empty());
    let damage = Damage { file: NOTE.into(), at: 0, len: size, statement: None };
    let copy = two.first().copied().or(tidied);
    let others = two.into_iter().skip(1).collect();
    Ok(Last { copy, others, mend, damage: told.then_some(damage).into_iter().collect() })
}

/// The files of a segment: whether there is one; if there are two, the generation of the new one; and the
/// generation of what is there otherwise.
///
/// The new one is the shorter one, whatever is damaged in their headers: a segment is tidied only if that
/// makes it shorter, a file that is not whole is shorter still, and no size changes afterwards.
fn two_files<F: Files>(files: &F, segment: u32) -> Result<(bool, Option<u32>, Option<u32>)> {
    let (mut found, mut there) = (vec![], false);
    for parity in [0, 1] {
        let Some(f) = files.open(&name(Kind::Statements, segment, parity), false)? else { continue };
        let (size, header) = (f.size()?, Header::read(&f)?);
        if size > 0 {
            // without a header the name still says whether it is odd
            let generation = header.map(|h| h.generation).filter(|g| g % 2 == parity);
            found.push((size, generation, if parity == 0 { 2 } else { 1 }));
            there |= size > HEADER.into() || header.is_some();
        }
    }
    Ok(match found[..] {
        [] => (false, None, None),
        // a last segment that was never finished is none
        [(_, generation, _)] => (there, None, generation),
        [a, b, ..] => {
            let (new, _) = if a.0 < b.0 { (a, b) } else { (b, a) };
            (there, Some(new.1.unwrap_or(new.2)), None)
        }
    })
}

impl<F: Files> Log<F> {
    /// Leave every segment with one file, as the log and the files say. `last_commit` is what the index may
    /// not have seen.
    pub(super) fn settle(&mut self, last: &Last, last_commit: &[(Head, Body)]) -> Result<()> {
        for (segment, generation) in last.copy.iter().chain(&last.others) {
            let done = last_commit.iter().any(|(h, _)| {
                // a generation without a header is known only by its name
                matches!(h.what, What::TidyDone { segment: s, generation: g }
                    if s == *segment && g % 2 == generation % 2)
            });
            self.settle_copy(*segment, *generation, done)?;
        }
        if last.mend {
            match last.copy {
                Some((segment, generation)) => write_note(&*self.files, segment, generation)?,
                None => chain::remove(&*self.files, NOTE)?,
            }
        }
        Ok(())
    }

    /// The last commit is cut off and may have been the word that a segment was tidied, confirmed and then
    /// damaged. If the segment has its new file that word was there: write it once more, for the index may
    /// not have seen it. It does no harm where the index has.
    pub(super) fn say_tidied_again(&mut self, segment: u32, generation: u32) -> Result<()> {
        if segment == 0 || segment >= self.statements.last {
            return Ok(());
        }
        let new = name(Kind::Statements, segment, generation);
        let is_new = match self.statements.segment(segment) {
            Err(Error::Damaged { .. }) => false,
            s => s?.name == new,
        };
        if is_new {
            let what = What::TidyDone { segment, generation };
            self.statements.append(&[New { what, body: &[], reserve: 0 }])?;
        }
        Ok(())
    }

    /// Where what is left of a row may be in a segment that was tidied, if it is not where the index says: the
    /// index can have the place from before, when the record's head was damaged after that and nobody could say
    /// where it went. The statements of the row, and whatever has no sound head, for that may be it.
    /// `None`: it is not there and was not, so the place is wrong.
    pub(super) fn strayed(&self, segment: u32, row: &Id) -> Result<Option<Vec<At>>> {
        if segment == 0 || segment > self.statements.last {
            return Ok(None);
        }
        let s = match self.statements.segment(segment) {
            Err(Error::Damaged { .. }) => return Ok(None),
            s => s?,
        };
        if s.header.is_some_and(|h| h.generation == 0) {
            return Ok(None);
        }
        let mut scan = self.statements.scan(&s, HEADER)?;
        let (mut found, mut gone) = (vec![], false);
        while let Some(item) = scan.next()? {
            match item {
                Item::Record(h, _) if matches!(&h.what, What::Statement { row: r, .. } if r == row) => found.push(h.at),
                // overwritten already, and maybe for this row
                Item::Garbage { zero: true, .. } => gone = true,
                Item::Garbage { from, to, .. } => {
                    found.push(At { segment, offset: from, len: to.saturating_sub(from) });
                }
                _ => {}
            }
        }
        Ok((gone || !found.is_empty()).then_some(found))
    }

    /// How many segments of statements there are. All but the last can be tidied.
    pub fn segments(&self) -> u32 {
        self.statements.last
    }

    /// How much of a segment of statements is needed. This reads the segment.
    pub fn usage(&self, segment: u32) -> Result<Usage> {
        let mut at = BEGIN;
        while !at_end(&self.statements, segment, &at)? {
            part(&self.statements, segment, &mut at, CHUNK)?;
        }
        let whole = self.statements.end_of(&*self.statements.segment(segment)?)?;
        Ok(Usage { live: at.to.into(), whole: whole.into() })
    }

    /// Write a segment of statements anew without the room of erased bodies, and delete the old one.
    /// The commit says what moved. `None`: there is nothing to gain.
    ///
    /// This is [`Log::begin_tidy`], all steps and [`Log::finish_tidy`] in one call, for whoever has the log for
    /// himself. A segment with damage in it is left as it is (`Error::Damaged`).
    pub fn tidy(&mut self, segment: u32, safe: Position) -> Result<Option<Commit>> {
        let mut t = self.begin_tidy(segment, safe)?;
        let done = loop {
            match t.step() {
                Ok(true) => {}
                done => break done,
            }
        };
        if let Err(e) = done {
            self.give_up_tidy(t)?;
            return Err(e);
        }
        self.finish_tidy(&mut t)
    }

    /// Begin to tidy a segment of statements. This writes nothing; the work is in [`Tidying::step`], which needs
    /// no log. One segment at a time: `Error::Invalid` while another [`Tidying`] is there.
    ///
    /// `safe` is the position the index has **flushed**: the segment must lie before it, or the index would
    /// begin after a power cut in the middle of a segment that is no longer the same.
    pub fn begin_tidy(&mut self, segment: u32, safe: Position) -> Result<Tidying<F>> {
        self.ready()?;
        if segment == 0 || segment >= self.statements.last || segment >= safe.segment {
            return Err(Error::Invalid("tidying a segment that is still in use"));
        }
        if self.tidying.as_ref().is_some_and(|c| Arc::strong_count(c) > 1) {
            return Err(Error::Invalid("tidying two segments at a time"));
        }
        // left over from one that was dropped
        self.drop_copy()?;
        let s = self.statements.segment(segment)?;
        let header = s.header.ok_or_else(|| Error::Damaged { file: s.name.clone(), at: 0 })?;
        let generation = header.generation.checked_add(1).ok_or(Error::Invalid("a segment tidied too often"))?;
        self.statements.set_copy(segment, Some(generation));
        let state = State { stage: Stage::Measuring, at: BEGIN, moved: vec![], file: None };
        let header = Header { generation, ..header };
        // so that a segment takes some steps also if it is small
        let chunk = (self.statements.size as usize / 4).clamp(512, CHUNK);
        let copy = Arc::new(Copy { segment, header, chunk, state: Mutex::new(state) });
        self.tidying = Some(copy.clone());
        Ok(Tidying { chain: self.statements.shared.clone(), copy })
    }

    fn is_mine(&self, t: &Tidying<F>) -> Result<()> {
        match self.tidying.as_ref().is_some_and(|c| Arc::ptr_eq(c, &t.copy)) {
            true => Ok(()),
            false => Err(Error::Invalid("a tidying that was finished, or of another log")),
        }
    }

    /// The new file takes the place of the old one, which is deleted. The commit says what moved. `None`: there
    /// was nothing to gain, and nothing was written. All steps must be done.
    ///
    /// The log is needed for one commit with its sync, and for cutting the old file to nothing, a second
    /// sync, and deleting it. Readers go on: they wait only while the segment changes its file.
    pub fn finish_tidy(&mut self, t: &mut Tidying<F>) -> Result<Option<Commit>> {
        self.ready()?;
        self.is_mine(t)?;
        let mut held = t.copy.hold();
        match held.state.stage {
            Stage::NothingToGain => {
                drop(held);
                self.drop_copy()?;
                return Ok(None);
            }
            Stage::Ready => {}
            _ => return Err(Error::Invalid("a tidying that is not ready")),
        }
        let (segment, generation) = (t.copy.segment, t.copy.header.generation);
        let what = What::TidyDone { segment, generation };
        let done = self.statements.append(&[New { what, body: &[], reserve: 0 }]);
        // some systems delete no file that is open
        (held.state.stage, held.state.file) = (Stage::Gone, None);
        let moved = std::mem::take(&mut held.state.moved);
        drop(held);
        let done = done.and_then(|_| self.settle_copy(segment, generation, true));
        self.or_stop(done)?;
        self.tidying = None;
        Ok(Some(Commit { moved: moved.into_iter().map(|m| (m.number, m.to)).collect(), ..self.commit() }))
    }

    /// Give up tidying a segment: the new file is removed and nothing has changed.
    pub fn give_up_tidy(&mut self, t: Tidying<F>) -> Result<()> {
        self.ready()?;
        self.is_mine(&t)?;
        self.drop_copy()
    }

    /// Remove the new file of a tidying that is not finished.
    fn drop_copy(&mut self) -> Result<()> {
        let Some(copy) = self.tidying.take() else { return Ok(()) };
        {
            let mut held = copy.hold();
            (held.state.stage, held.state.file) = (Stage::Gone, None);
        }
        let removed = chain::remove(&*self.files, &copy.name());
        self.or_stop(removed)?;
        self.statements.set_copy(copy.segment, None);
        Ok(())
    }

    /// Of the two files of a segment only one may stay. `generation` is the new one; `done`: the log says that
    /// it is the segment now. If the old one is gone, it is too: that is deleted only after the log said so.
    pub(super) fn settle_copy(&self, segment: u32, generation: u32, done: bool) -> Result<()> {
        let there = |generation: u32| {
            let Some(f) = self.files.open(&name(Kind::Statements, segment, generation), false)? else {
                return Ok(None);
            };
            Ok::<_, Error>(Some((f.size()? > HEADER.into(), Header::read(&f)?.is_some())))
        };
        let old = generation.wrapping_sub(1);
        let (is_old, is_new) = (there(old)?, there(generation)?);
        let is_there = |f: Option<(bool, bool)>| f.is_some_and(|(long, header)| long || header);
        if is_there(is_old) && is_there(is_new) {
            let gone = if done { old } else { generation };
            // no reader opens the one that goes any more
            self.statements.set_copy(segment, (!done).then_some(generation));
            chain::remove(&*self.files, &name(Kind::Statements, segment, gone))?;
        } else {
            // one of them was cut to nothing already
            let gone = if is_there(is_old) { generation } else { old };
            chain::remove(&*self.files, &name(Kind::Statements, segment, gone))?;
        }
        self.statements.set_copy(segment, None);
        Ok(())
    }

    /// Where every statement of a segment is.
    pub(super) fn places(&self, segment: u32) -> Result<Vec<(Number, At)>> {
        let s = self.statements.segment(segment)?;
        let mut scan = self.statements.scan(&s, HEADER)?;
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
            u.whole += u64::from(self.own.end_of(&s)?);
            let mut scan = self.own.scan(&s, HEADER)?;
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
        let mut scan = self.own.scan(&s, HEADER)?;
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

/// Whoever still has a step to do finds that there is no log any more.
impl<F: Files> Drop for Log<F> {
    fn drop(&mut self) {
        if let Some(copy) = &self.tidying {
            copy.hold().state.stage = Stage::Gone;
        }
    }
}
