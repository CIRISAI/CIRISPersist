//! Tidying: getting back the room of what is overwritten.
use super::{
    chain::{self, nothing_in, Chain, Found, Header, Kind, New, HEADER},
    record::{self, Body, Bytes, Head, Seal, Target, What, FIXED},
    reserve::with_room,
    scan::{Hole, Item, Scanner},
    shared::{name, Shared},
    Current, Damage, Harm, Log,
};
use crate::{
    files::{Durability, File, Files},
    index::{Commit, Fact},
    types::{At, Number, Position, Rule},
    Error, Result,
};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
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
    /// Held while the new file is synced without the state: whoever closes the log waits for that.
    syncing: Mutex<()>,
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
    ///
    /// A copy that a step failed on is given up, and is only still there. It goes as a whole: a record that did not arrive has no
    /// room to be overwritten in, and an erasure asks for none.
    pub fn wipe(&self, chain: &Chain<F>, targets: &[Target]) -> Result<()> {
        let Some(file) = &self.state.file else { return Ok(()) };
        if self.state.stage == Stage::Broken {
            file.truncate(0)?;
            return file.sync();
        }
        let mut some = false;
        for t in targets.iter().filter(|t| t.at.segment == self.copy.segment) {
            let i = self.state.moved.binary_search_by_key(&t.at.offset, |m| m.from);
            let Some(m) = i.ok().and_then(|i| self.state.moved.get(i)) else { continue };
            overwrite::<F>(file, chain.seal(m.to.segment), m.to, m.head, &t.kept)?;
            some = true;
        }
        match some {
            true => file.sync(),
            false => Ok(()),
        }
    }
}

/// Overwrite the body of a record in a file that is not the segment yet.
fn overwrite<F: Files>(file: &F::File, seal: Seal, at: At, head: u32, kept: &[u8]) -> Result<()> {
    let area = at.len.saturating_sub(head) as usize;
    let kept = kept.get(..kept.len().min(area)).unwrap_or_default();
    let mut b = kept.to_vec();
    b.resize(area, 0);
    file.write_at(&b, u64::from(at.offset) + u64::from(head))?;
    file.write_at(&record::mark(seal, at.offset, kept), u64::from(at.offset) + u64::from(record::MARK_AT))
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
                let header = Header { end: held.state.at.to, ..self.copy.header };
                let syncing = self.copy.syncing.lock().unwrap_or_else(PoisonError::into_inner);
                drop(held);
                let done = || {
                    file.sync()?;
                    // last, so that a file with a header is a whole one
                    file.write_at(&header.encode(), 0)?;
                    file.sync()
                };
                let done = done();
                drop(file);
                drop(syncing);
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
        let file = chain::make(files, &self.copy.name())?;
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
            // the log keeps saying that something was here, with the head alone
            Item::Garbage { hole: Hole::Blank, from, to } => {
                let blank = record::encode_blank(seal, at.to, FIXED as u32).ok_or_else(|| damaged(from))?;
                b.extend(&blank);
                at.to = at.to.checked_add(blank.len() as u32).ok_or_else(|| damaged(from))?;
                at.from = to;
                if at.records == 0 {
                    at.start = at.to;
                }
                continue;
            }
            Item::Garbage { from, .. } => return Err(damaged(from)),
        };
        at.from = h.at.offset + h.at.len;
        let was = b.len();
        match (&h.what, body) {
            (What::Other(_), _) | (_, Body::Damaged) | (_, Body::Erased(None)) => return Err(damaged(h.at.offset)),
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
            (What::Erase { .. } | What::EraseVoice { .. }, _) => {
                // the index needs to know of it; what it overwrote is long done
                record::encode(b, seal, at.to, &h.what, &record::encode_targets(&[]), 0);
                at.records += 1;
            }
            // an index from before this word may come back, and has the places that the segment had then
            (What::TidyDone { .. }, _) => {
                record::encode(b, seal, at.to, &h.what, &[], 0);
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

pub(super) const NOTE: &str = "tidying";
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
    let f = chain::make(files, NOTE)?;
    f.write_at(&both, 0)?;
    f.sync()
}

/// What the files say about the last tidying, before the log is read.
#[derive(Default)]
pub(super) struct Last {
    /// The segment and the generation of its new file, if there was a tidying. Whether it was finished is
    /// another question: [`Log::settle_copy`].
    pub copy: Option<(u32, u32)>,
    /// Other segments with two files: also these are settled. `true`: they were finished, for the note is of a
    /// later tidying. An old file can be back where the files do not keep their syncs.
    pub others: Vec<(u32, u32, bool)>,
    /// Syncs are not kept, so a file that was deleted may be back, and one that was written may be gone.
    pub loose: bool,
    /// The note has to be written again.
    pub mend: bool,
    /// What the open has to tell of.
    pub damage: Vec<Damage>,
}

impl Last {
    /// The log begins here. What was tidied before that is of a lost log, whose files nobody touches.
    pub fn only_from(&mut self, first: u32) {
        self.others.retain(|o| o.0 >= first);
        if self.copy.is_some_and(|c| c.0 < first) {
            self.copy = None;
            self.damage.retain(|d| d.file != NOTE);
        }
    }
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
    // asked only now: some files know it once one of them was opened
    let loose = files.durability() == Durability::BestEffort;
    let note = sound.first().copied();
    let mend = sound.len() < 2;
    if note.is_some() && !loose {
        return Ok(Last { copy: note, mend, ..Last::default() });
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
    if let Some(note) = note {
        let others = two.into_iter().filter(|t| t.0 != note.0).map(|(n, generation)| (n, generation, true)).collect();
        return Ok(Last { copy: Some(note), others, loose, mend, damage: vec![] });
    }
    // A power cut while the first note is written leaves none. But then there is no second file either: that
    // is made after the note is safe, so two files without one are damage. With one file each nothing is
    // missing, and the note is written again.
    let (mend, told) = (something || tidied.is_some() || !two.is_empty(), !two.is_empty());
    let damage = Damage::of(Harm::Note, NOTE.into(), 0, size);
    let copy = two.first().copied().or(tidied);
    let others = two.into_iter().skip(1).map(|(n, generation)| (n, generation, false)).collect();
    Ok(Last { copy, others, loose, mend, damage: told.then_some(damage).into_iter().collect() })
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
    /// not have seen. False: the index has places that are no more, and has to be made again.
    /// The others, segment and generation, have two files still, for [`Log::finish_again`] once all is done that the last commit asks for.
    pub(super) fn settle(
        &mut self,
        last: &mut Last,
        last_commit: &[(Head, Body)],
        rule: &dyn Rule,
        say: &mut dyn FnMut(&[Damage]) -> Result<()>,
    ) -> Result<(bool, Vec<(u32, u32)>)> {
        let (mut fits, mut again) = (true, vec![]);
        let copy = last.copy.map(|(segment, generation)| (segment, generation, false));
        let all: Vec<_> = copy.into_iter().chain(last.others.iter().copied()).collect();
        for (segment, generation, finished) in all {
            let old = self.there(segment, generation.wrapping_sub(1))?.is_some();
            let new = self.there(segment, generation)?;
            let mut done = finished
                || last_commit.iter().any(|(h, _)| {
                    // A generation without a header is known only by its name, and every second one has the same. A word of
                    // an earlier one stays in the log (`part`), and it says nothing of a file that is not whole.
                    matches!(h.what, What::TidyDone { segment: s, generation: g }
                        if s == segment && (g == generation || g % 2 == generation % 2 && new == Some(true)))
                });
            if !done && old && new == Some(true) {
                // It is whole, so it may have been finished long ago and the old file is back. Where that cannot
                // be told it counts: it has all the old one has, and what was erased since is overwritten in it,
                // but for what the last commit may still have to do.
                let (word, sure) = self.word_of(segment, generation, last.damage.is_empty())?;
                done = word.is_some() || !sure;
                if word.is_none() && !sure {
                    self.erase_in_the_new(segment, generation, last_commit, rule, &mut |lost| {
                        say(std::slice::from_ref(&lost))?;
                        last.damage.push(lost);
                        Ok(())
                    })?;
                    again.push((segment, generation));
                    continue;
                }
            } else if last.loose && old && new.is_none() && Some((segment, generation)) == last.copy {
                match self.word_of(segment, generation, true)?.0 {
                    // it was finished, and the file it made is lost
                    Some(word) => {
                        fits = false;
                        let file = name(Kind::Statements, segment, generation);
                        let lost = Damage::of(Harm::Segment, file, 0, 0);
                        say(std::slice::from_ref(&lost))?;
                        last.damage.push(lost);
                        self.erase_again(segment, word)?;
                    }
                    // it was given up: the note says nothing that has to be looked at each time
                    None => (last.copy, last.mend) = (None, true),
                }
            }
            self.settle_copy(segment, generation, done)?;
        }
        if last.mend {
            match last.copy {
                Some((segment, generation)) => {
                    with_room(&*self.files, &mut || write_note(&*self.files, segment, generation))?
                }
                None => chain::remove(&*self.files, NOTE)?,
            }
        }
        Ok((fits, again))
    }

    /// A tidying was finished, and the word of that cannot be read any more: it is said once more, and only then the old file
    /// goes. That it was there beside a whole new one is all that told of it.
    pub(super) fn finish_again(&mut self, segment: u32, generation: u32) -> Result<()> {
        self.say_tidied(segment, generation)?;
        self.settle_copy(segment, generation, true)
    }

    fn say_tidied(&mut self, segment: u32, generation: u32) -> Result<()> {
        let what = What::TidyDone { segment, generation };
        let files = self.files.clone();
        with_room(&*files, &mut || {
            self.statements.append(&[New { what: what.clone(), body: &[], reserve: 0 }]).map(drop)
        })
    }

    /// Whether a segment has this file; `true`: with a sound header of this log, so it is whole.
    fn there(&self, segment: u32, generation: u32) -> Result<Option<bool>> {
        let Some(f) = self.files.open(&name(Kind::Statements, segment, generation), false)? else { return Ok(None) };
        let header = Header::read(&f)?.is_some_and(|h| h.salt == self.statements.salt);
        Ok((header || f.size()? > HEADER.into()).then_some(header))
    }

    /// Where the log says that this tidying was finished, and whether that is all it can say: a word may be
    /// damaged. If the note does not name this tidying as the last one, the word may also have been left out when
    /// its own segment was tidied. This reads the log from the segment on, so
    /// it is asked only if there are two whole files.
    fn word_of(&self, segment: u32, generation: u32, named: bool) -> Result<(Option<Position>, bool)> {
        let word = What::TidyDone { segment, generation };
        let mut sure = true;
        for n in segment.saturating_add(1)..=self.statements.last {
            let s = match self.statements.segment(n) {
                Err(Error::Damaged { .. }) => {
                    sure = false;
                    continue;
                }
                s => s?,
            };
            sure &= named || s.header.is_some_and(|h| h.generation == 0);
            let mut scan = self.statements.scan(&s, HEADER)?;
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(h, _) if h.what == word => {
                        return Ok((Some(Position { segment: n, offset: h.at.offset }), true));
                    }
                    Item::Record(..) => {}
                    Item::Garbage { .. } => sure = false,
                }
            }
        }
        Ok((None, sure))
    }

    /// Carry out in the new file the erasures of the last commit. Whatever has no sound head there goes too, for that may be of the row, and nobody can read it: `say` is
    /// told of each such place before.
    fn erase_in_the_new(
        &self,
        segment: u32,
        generation: u32,
        last_commit: &[(Head, Body)],
        rule: &dyn Rule,
        say: &mut dyn FnMut(Damage) -> Result<()>,
    ) -> Result<()> {
        let name = name(Kind::Statements, segment, generation);
        let Some(file) = self.files.open(&name, false)? else { return Ok(()) };
        let (seal, size) = (self.statements.seal(segment), u32::try_from(file.size()?).unwrap_or(u32::MAX));
        for (by, list) in last_commit.iter().filter(|(h, _)| h.what.is_erasure()) {
            let (mut there, mut scan) = (vec![], Scanner::new(&file, seal, HEADER, size));
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(h, body) if by.what.erases(&h.what) => there.push((h, body)),
                    Item::Garbage { from, to, hole: Hole::Text } => {
                        nothing_in(&mut Scanner::new(&file, seal, from, size), &name, to)?;
                        say(Damage::of(Harm::Hole, name.clone(), from.into(), (to - from).into()))?;
                        let blank = record::encode_blank(seal, from, to - from);
                        file.write_at(&blank.unwrap_or_else(|| vec![0; (to - from) as usize]), from.into())?;
                    }
                    _ => {}
                }
            }
            let list = match list {
                Body::Whole(b) => record::decode_targets(b).unwrap_or_default(),
                _ => vec![],
            };
            let list: Vec<_> = list.into_iter().filter(|t| t.at.segment == segment).collect();
            // the erasure came after the tidying, so its places are those of this file, or it came before that
            let is_of_this = list.iter().all(|t| there.iter().any(|(h, _)| h.at == t.at));
            for (h, body) in &there {
                // Read from the text. Where that is hurt, or a kill came between its zeros and its mark, the list has it.
                let mut kept = body.kept(h.area(), rule);
                for t in list.iter().filter(|_| body.kept(0, rule).is_none()) {
                    let is_it = match is_of_this {
                        true => t.at == h.at,
                        false => match self.statements.look(t.at, &|w| by.what.erases(w))? {
                            Found::It(old) => old.what.number() == h.what.number(),
                            _ => false,
                        },
                    };
                    if is_it {
                        kept = Some(t.kept.clone());
                    }
                }
                overwrite::<F>(&file, seal, h.at, h.head_len, kept.as_deref().unwrap_or(record::NOT_KNOWN))?;
            }
        }
        file.sync()
    }

    /// A segment has a file from before `from` again: overwrite in it what was erased since.
    fn erase_again(&self, segment: u32, from: Position) -> Result<()> {
        let (mut rows, mut voices) = (HashSet::new(), HashSet::new());
        for n in from.segment..=self.statements.last {
            let s = match self.statements.segment(n) {
                Err(Error::Damaged { .. }) => continue,
                s => s?,
            };
            let mut scan = self.statements.scan(&s, if n == from.segment { from.offset } else { HEADER })?;
            while let Some(item) = scan.next()? {
                match item {
                    Item::Record(Head { what: What::Erase { row }, .. }, _) => _ = rows.insert(row),
                    Item::Record(Head { what: What::EraseVoice { number, .. }, .. }, _) => _ = voices.insert(number),
                    _ => {}
                }
            }
        }
        let s = self.statements.segment(segment)?;
        let mut scan = self.statements.scan(&s, HEADER)?;
        while let Some(item) = scan.next()? {
            let Item::Record(h, body) = item else { continue };
            if let (What::Statement { row, number, .. }, false) = (&h.what, matches!(body, Body::Erased(_))) {
                if rows.contains(row) || voices.contains(number) {
                    // what the rule read from it is not known here
                    let by = What::EraseVoice { number: *number, row: *row };
                    self.wipe_statements(&by, &[Target { at: h.at, kept: vec![] }])?;
                }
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
            self.say_tidied(segment, generation)?;
        }
        Ok(())
    }

    /// Where what is left of what this erases may be in a segment that was tidied, if it is not where the index says: the
    /// index can have the place from before, when the record's head was damaged after that and nobody could say
    /// where it went. The statements of it, and whatever has no sound head, for that may be it.
    /// `None`: it is not there and was not, so the place is wrong.
    pub(super) fn strayed(&self, segment: u32, by: &What) -> Result<Option<Vec<At>>> {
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
                Item::Record(h, _) if by.erases(&h.what) => found.push(h.at),
                // nothing is left there, and it may have been this one
                Item::Garbage { hole: Hole::Blank | Hole::Zeros, .. } => gone = true,
                Item::Garbage { from, to, .. } => {
                    found.push(At { segment, offset: from, len: to.saturating_sub(from) });
                }
                _ => {}
            }
        }
        // its end is lost, or it never was whole
        gone |= s.header.is_none_or(|h| h.end > s.size);
        Ok((gone || !found.is_empty()).then_some(found))
    }

    /// How many segments of statements there are. All but the last can be tidied.
    pub fn segments(&self) -> u32 {
        self.statements.last
    }

    /// How much of a segment of statements is needed. This reads the segment.
    pub fn usage(&self, segment: u32) -> Result<Usage> {
        if segment < self.statements.first {
            // of a log that was lost
            return Ok(Usage::default());
        }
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
    /// himself. A segment with damage in it is left as it is (`Error::Damaged`): stop, and tell an operator. That holds for
    /// zeros too, which the log did not write. Once an index was made from the log and told of the damage, [`Log::walk`]
    /// has written over it, and the segment can be tidied; it goes on saying that something is missing there.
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
        if segment < self.statements.first {
            return Err(Error::Invalid("tidying a segment that is not of this log"));
        }
        if segment >= self.statements.last || segment >= safe.segment {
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
        let copy = Arc::new(Copy { segment, header, chunk, syncing: Mutex::default(), state: Mutex::new(state) });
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
        if let Err(e) = self.or_stop(done) {
            if !self.stopped {
                // There was no room for the commit. The new file is whole, and what is erased from now on is not overwritten in
                // it, so it goes now. If it does not, that stops the log.
                _ = self.drop_copy();
            }
            return Err(e);
        }
        self.tidying = None;
        self.fill_reserve();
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
        let old = generation.wrapping_sub(1);
        let (is_old, is_new) = (self.there(segment, old)?.is_some(), self.there(segment, generation)?.is_some());
        if is_old && is_new {
            let gone = if done { old } else { generation };
            if done {
                // Its header was written last, once all else was safe. The process that wrote it may have ended before
                // the header was synced, or that sync failed, and a sync alone does not mend that.
                if let Some(f) = self.files.open(&name(Kind::Statements, segment, generation), false)? {
                    if let Some(h) = Header::read(&f)? {
                        f.write_at(&h.encode(), 0)?;
                    }
                    f.sync()?;
                }
            }
            // no reader opens the one that goes any more
            self.statements.set_copy(segment, Some(gone));
            chain::remove(&*self.files, &name(Kind::Statements, segment, gone))?;
        } else {
            // one of them was cut to nothing already
            let gone = if is_old { generation } else { old };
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

    /// How much of the own facts is needed. This reads all of them. A segment that is gone takes no
    /// room and has nothing.
    pub fn usage_facts(&self) -> Result<Usage> {
        let mut u = Usage::default();
        for n in self.own.first..=self.own.last {
            let s = match self.own.segment(n) {
                Err(Error::Damaged { .. }) => continue,
                s => s?,
            };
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
    /// A damaged record stops this with `Error::Damaged`, for it may have been a fact that is needed. That means stop, and
    /// tell an operator: no program goes on with `give_up_damaged` by itself. With
    /// `give_up_damaged` it is deleted with its segment.
    ///
    /// A segment that is gone is damage too. With `give_up_damaged` it is given up like the rest, and from then on the
    /// log has no trace that it was ever there: whoever makes an index from the log is not told that facts are missing.
    /// So whoever calls this writes that down before. An index that is kept still names those facts, and reading
    /// them says "damaged" until they are written anew or deleted.
    pub fn tidy_facts(&mut self, safe: Position, current: Current, give_up_damaged: bool) -> Result<Option<Commit>> {
        self.ready()?;
        let done = self.tidy_facts_now(safe, current, give_up_damaged);
        self.fill_reserve();
        done
    }

    fn tidy_facts_now(&mut self, safe: Position, current: Current, give_up_damaged: bool) -> Result<Option<Commit>> {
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
            let mut dropped = self.own.drop_before(first);
            // the note is some hundred bytes, and what it lets go is at least a segment
            if matches!(dropped, Err(Error::Full)) && self.own.intact && self.give_room() {
                dropped = self.own.drop_before(first);
            }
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
        let at = self
            .append(super::Which::Facts, &new, super::Use::Neither)
            .and_then(|at| self.wipe_facts(&old).map(|()| at));
        let at = self.or_stop(at)?;
        let facts = old.iter().zip(at).map(|((space, key, _), at)| Fact::Put(*space, key.to_vec(), at));
        Ok(Some(Commit { facts: facts.collect(), ..self.commit() }))
    }

    /// The facts of a segment that are needed.
    fn live(&self, segment: u32, current: Current, give_up_damaged: bool) -> Result<Vec<(What, At, Vec<u8>)>> {
        let s = match self.own.segment(segment) {
            Err(Error::Damaged { .. }) if give_up_damaged => return Ok(vec![]),
            s => s?,
        };
        let mut scan = self.own.scan(&s, HEADER)?;
        let mut live = vec![];
        while let Some(item) = scan.next()? {
            let bad = match item {
                // of a value that was to go, or of a fact that nobody knew any more when this was written over it
                Item::Garbage { hole: Hole::Blank, .. } => continue,
                Item::Garbage { from, .. } => from,
                Item::Record(h, body) => {
                    if matches!(h.what, What::Other(_)) {
                        // whoever wrote it needs it
                        return Err(Error::Damaged { file: s.name.clone(), at: h.at.offset.into() });
                    }
                    let What::Put { space, key, .. } = &h.what else { continue };
                    let now = current(*space, key)?;
                    match body {
                        Body::Erased(_) => continue,
                        // something newer is known, so nobody reads this one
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
        // Another log may be opened on these files at once and delete some of them. So nobody who still has a
        // reader, a writer or a tidying of this one keeps a file open.
        if let Some(copy) = &self.tidying {
            let mut held = copy.hold();
            (held.state.stage, held.state.file) = (Stage::Gone, None);
            drop(held);
            drop(copy.syncing.lock());
        }
        self.close_writers(None);
        self.statements.shut();
        self.own.shut();
    }
}
