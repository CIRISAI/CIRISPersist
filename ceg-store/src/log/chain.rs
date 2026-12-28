//! A chain of numbered segments, written at its end. There are two: the statements', and that of this
//! device's own facts.
use super::{
    record::{self, Body, Bytes, Head, Seal, What, ALIGN, END, FIXED, MARK_AT},
    scan::{self, Item, Scanner},
};
use crate::{
    files::{File, Files},
    types::{At, Number, Position},
    Error, Result,
};
use std::sync::{Arc, Mutex, PoisonError};

/// Where the first record of a segment begins.
pub(super) const HEADER: u32 = 1024;
const COPY: usize = 512;
const HEADER_LEN: usize = 48;
const HEADER_MAGIC: [u8; 8] = *b"cegstor1";
const FIRST_MAGIC: [u8; 8] = *b"cegfirst";
/// No commit is larger, and no segment much larger than two of these: an offset always fits 32 bits.
pub(super) const MAX_COMMIT: u32 = 1 << 30;
/// So many files are kept open.
const OPEN: usize = 32;
/// A missing segment is stepped over if one of so many after it is there.
const GAP: u32 = 8;

/// What the two chains differ in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Statements,
    Own,
}

/// What a segment says about itself, twice, in two sectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Header {
    pub kind: Kind,
    pub segment: u32,
    /// How often it was tidied. Odd generations have a name of their own.
    pub generation: u32,
    /// Where the segment before it ended when this one was begun.
    pub previous_end: u32,
    pub salt: u64,
    /// The next statement's number when it was begun.
    pub next: Number,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut h = HEADER_MAGIC.to_vec();
        for n in [self.kind as u32, self.segment, self.generation, self.previous_end] {
            h.extend(n.to_le_bytes());
        }
        h.extend(self.salt.to_le_bytes());
        h.extend(self.next.to_le_bytes());
        h.extend([0; 4]);
        h.extend(crc32fast::hash(&h).to_le_bytes());
        debug_assert_eq!(h.len(), HEADER_LEN);
        let mut out = h.clone();
        out.resize(COPY, 0);
        out.extend(h);
        out.resize(HEADER as usize, 0);
        out
    }

    fn decode(b: &[u8]) -> Option<Header> {
        let body = b.get(..HEADER_LEN - 4)?;
        let mut r = Bytes(b.get(..HEADER_LEN)?);
        if r.array()? != HEADER_MAGIC {
            return None;
        }
        let kind = match r.u32()? {
            0 => Kind::Statements,
            1 => Kind::Own,
            _ => return None,
        };
        let (segment, generation, previous_end) = (r.u32()?, r.u32()?, r.u32()?);
        let (salt, next, _) = (r.u64()?, r.u64()?, r.u32()?);
        let h = Header { kind, segment, generation, previous_end, salt, next };
        (r.u32()? == crc32fast::hash(body)).then_some(h)
    }

    fn read<F: File>(file: &F) -> Result<Option<Header>> {
        for _ in 0..2 {
            let mut b = vec![0; HEADER as usize];
            let n = file.read_at(&mut b, 0)?;
            b.truncate(n);
            let found = Header::decode(&b).or_else(|| Header::decode(b.get(COPY..)?));
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }
}

/// An open segment.
pub(super) struct Segment<F> {
    pub number: u32,
    pub file: F,
    pub name: String,
    pub size: u32,
    /// `None`: both copies are damaged, or it was never finished.
    pub header: Option<Header>,
}

/// A record to be written.
pub(super) struct New<'a> {
    pub what: What,
    pub body: &'a [u8],
    /// Room to keep this much should the body be overwritten.
    pub reserve: usize,
}

/// What a record at a place turned out to be.
pub(super) enum Found {
    /// The one that was looked for.
    It(Head),
    /// A sound record, but another one, or the segment is gone.
    Other,
    /// Nothing sound.
    Unsound,
}

/// How a chain was found.
pub(super) struct Opened {
    /// Where the index may go on: false if there is no such place.
    pub covers_ok: bool,
    /// Bytes after the last whole commit, now cut off.
    pub cut: u64,
    /// What was cut off may have been the confirmed record of an erasure, with one place damaged.
    pub cut_erasure: bool,
    /// The last commit, unless the index has it: what it asks for beside itself may not be done.
    pub last: Vec<(Head, Body)>,
}

pub(super) struct Chain<F: Files> {
    files: Arc<F>,
    pub kind: Kind,
    salt: u64,
    size: u32,
    pub first: u32,
    pub last: u32,
    pub len: u32,
    pub next: Number,
    /// See [`Chain::append`].
    pub intact: bool,
    /// The longest unused first.
    open: Mutex<Vec<Arc<Segment<F::File>>>>,
}

/// How long a commit of these records is, if it is not too long.
pub(super) fn commit_len(new: &[New]) -> Result<u64> {
    let len = new.iter().map(|n| record::length(&n.what, n.body.len(), n.reserve) as u64).sum::<u64>() + END as u64;
    if len > MAX_COMMIT.into() {
        return Err(Error::Invalid("a commit of more than 1 GiB"));
    }
    Ok(len)
}

/// Cut a file to nothing, safely, and delete it. The deletion itself may not outlive a power cut; an
/// empty file that comes back says nothing.
pub(super) fn remove<F: Files>(files: &F, name: &str) -> Result<()> {
    if let Some(f) = files.open(name, false)? {
        f.truncate(0)?;
        f.sync()?;
        drop(f);
        files.delete(name)?;
    }
    Ok(())
}

impl<F: Files> Chain<F> {
    pub fn name(kind: Kind, segment: u32, generation: u32) -> String {
        match (kind, generation % 2) {
            (Kind::Statements, 0) => format!("log-{segment:08}"),
            (Kind::Statements, _) => format!("log-{segment:08}-b"),
            (Kind::Own, _) => format!("own-{segment:08}"),
        }
    }

    pub fn seal(&self, segment: u32) -> Seal {
        Seal { salt: self.salt, segment }
    }

    pub fn end(&self) -> Position {
        Position { segment: self.last, offset: self.len }
    }

    /// Open a segment, or `None` if there is none, or one that was never finished.
    fn find(files: &F, kind: Kind, segment: u32) -> Result<Option<Segment<F::File>>> {
        let mut best: Option<Segment<F::File>> = None;
        for generation in 0..if kind == Kind::Statements { 2 } else { 1 } {
            let name = Self::name(kind, segment, generation);
            let Some(file) = files.open(&name, false)? else { continue };
            let size = u32::try_from(file.size()?).unwrap_or(u32::MAX);
            let header = Header::read(&file)?.filter(|h| h.kind == kind && h.segment == segment);
            if header.is_none() && size <= HEADER {
                continue;
            }
            let of = |s: &Segment<F::File>| s.header.map(|h| h.generation);
            let s = Segment { number: segment, file, name, size, header };
            if best.as_ref().is_none_or(|b| of(b) < of(&s)) {
                best = Some(s);
            }
        }
        Ok(best)
    }

    /// A segment of the chain. One that should be there and is not is damage.
    pub fn segment(&self, n: u32) -> Result<Arc<Segment<F::File>>> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = open.iter().position(|s| s.number == n) {
            let s = open.remove(i);
            open.push(s);
        } else {
            let s = Self::find(&self.files, self.kind, n)?;
            let s = s.ok_or_else(|| Error::Damaged { file: Self::name(self.kind, n, 0), at: 0 })?;
            if open.len() >= OPEN {
                open.remove(0);
            }
            open.push(Arc::new(s));
        }
        open.last().cloned().ok_or(Error::Stopped)
    }

    pub fn close(&self, n: u32) {
        self.open.lock().unwrap_or_else(PoisonError::into_inner).retain(|s| s.number != n);
    }

    /// The end of what counts in a segment.
    pub fn end_of(&self, s: &Segment<F::File>) -> u32 {
        if s.number == self.last {
            self.len
        } else {
            s.size
        }
    }

    /// Open a chain, of which the index covers what is before `covers`, and cut off what was never
    /// confirmed.
    pub fn open(files: Arc<F>, kind: Kind, size: u32, salt: u64, covers: Position) -> Result<(Self, Opened)> {
        let first = if kind == Kind::Own { read_first(&*files, covers.segment)? } else { 1 };
        let mut c = Chain {
            files,
            kind,
            salt,
            size,
            first,
            last: 0,
            len: HEADER,
            next: 1,
            intact: false,
            open: Mutex::new(vec![]),
        };
        let there = |n: u32| Ok::<_, Error>(Self::find(&c.files, kind, n)?.is_some());
        let mut last = if covers.segment >= first && there(covers.segment)? { covers.segment } else { 0 };
        if last == 0 {
            last = first - 1;
        }
        'up: loop {
            for n in last.saturating_add(1)..=last.saturating_add(GAP) {
                if there(n)? {
                    last = n;
                    continue 'up;
                }
            }
            break;
        }
        let covers_nothing = covers == Position::default();
        if last < first {
            if !covers_nothing || first > 1 {
                return Err(Error::Damaged { file: Self::name(kind, first, 0), at: 0 });
            }
            c.begin(first, 0)?;
            return Ok((c, Opened { covers_ok: true, cut: 0, cut_erasure: false, last: vec![] }));
        }
        c.last = last;
        c.salt = c.salt_of()?;
        let s = c.segment(last)?;
        let covers_ok = covers_nothing || c.is_place(covers)?;

        // where to read from, and what is confirmed whatever is read there
        let here = covers_ok && covers.segment == last;
        let after_end = here && covers.offset > HEADER && c.end_before(&s, covers.offset)?.is_some();
        let from = if after_end { covers.offset } else { HEADER };
        let floor = if here { covers.offset } else { HEADER };
        let seal = c.seal(last);
        let mut t = scan::tail(&s.file, seal, from, floor, s.size)?;
        if t.end < s.size {
            // a wrong bit on the way here must not cost a commit that is there
            let again = scan::tail(&s.file, seal, from, floor, s.size)?;
            if again.end > t.end {
                t = again;
            }
        }
        c.len = t.end;
        let before = match s.header {
            Some(h) => h.next,
            None if last > first => c.last_number(last - 1)?,
            None => 1,
        };
        let by_index = if after_end { c.end_before(&s, covers.offset)?.unwrap_or(1) } else { 1 };
        c.next = t.next.max(before).max(by_index).max(1);

        let cut = s.size.saturating_sub(t.end);
        let cut_erasure = cut > 0 && kind == Kind::Statements && c.is_like_an_erasure(&s, t.end)?;
        if cut > 0 {
            s.file.truncate(t.end.into())?;
        }
        // A sync that failed may have left bytes that can be read and are not on the disk. Only the last
        // commit can be such, and none that the index has: write it once more.
        let again = match t.last {
            Some(HEADER) => Some(0..t.end),
            Some(start) => Some(start..t.end),
            None if t.end == HEADER && s.header.is_some() => Some(0..0),
            None => None,
        };
        if let Some(r) = &again {
            let mut b = c.read_twice(&s, r.start, r.end)?;
            if let (0, Some(h)) = (r.start, s.header) {
                let head = h.encode();
                b.resize(b.len().max(head.len()), 0);
                b[..head.len()].copy_from_slice(&head);
            }
            s.file.write_at(&b, r.start.into())?;
        }
        if cut > 0 || again.is_some() {
            s.file.sync()?;
        }
        // A segment may have been begun for the second commit of a tidying: then the last one is in the
        // segment before.
        let (mut of, mut at) = (s.clone(), t.last.map(|start| start..t.end));
        if at.is_none() && !here && t.end == HEADER && last > first {
            if let Ok(before) = c.segment(last - 1) {
                let covered = covers_ok && covers.segment == before.number;
                let floor = if covered { covers.offset } else { HEADER };
                let t = scan::tail(&before.file, c.seal(before.number), HEADER, floor, before.size)?;
                (of, at) = (before, t.last.map(|start| start..t.end));
            }
        }
        let mut found = vec![];
        if let Some(r) = at {
            let mut scan = Scanner::new(&of.file, c.seal(of.number), r.start, r.end);
            while let Some(i) = scan.next()? {
                if let Item::Record(h, b) = i {
                    found.push((h, b));
                }
            }
        }
        drop(of);
        drop(s);
        c.close(last);
        if here && !after_end && t.last.is_none() && covers.offset > HEADER {
            // the end record of a confirmed commit is damaged: a new one, so that the commit always counts
            c.append(&[])?;
        }
        Ok((c, Opened { covers_ok, cut: cut.into(), cut_erasure, last: found }))
    }

    /// Whether what begins here and does not count is a commit of one erasure in which something is damaged,
    /// and not only half written: its record is sound, or it is not and there are bytes in its place with a
    /// sound end behind it. This may be wrong; it only says that a look is worth its time.
    fn is_like_an_erasure(&self, s: &Segment<F::File>, at: u32) -> Result<bool> {
        let mut scan = Scanner::new(&s.file, self.seal(s.number), at, s.size);
        match scan.next()? {
            Some(Item::Record(h, _)) => Ok(matches!(h.what, What::Erase { .. })),
            Some(Item::Garbage { .. }) => {
                let mut b = [0; ALIGN];
                let n = s.file.read_at(&mut b, at.into())?;
                let end = scan.next()?;
                let ends = matches!(&end, Some(Item::Record(h, _))
                    if matches!(h.what, What::End { start, records: 1, .. } if start == at));
                Ok(n == ALIGN && b != [0; ALIGN] && ends)
            }
            None => Ok(false),
        }
    }

    /// The salt every checksum of this chain has in it. Each segment says it.
    fn salt_of(&self) -> Result<u64> {
        for n in (self.first..=self.last).rev() {
            if let Some(h) = Self::find(&self.files, self.kind, n)?.and_then(|s| s.header) {
                return Ok(h.salt);
            }
        }
        Err(Error::Damaged { file: Self::name(self.kind, self.last, 0), at: 0 })
    }

    fn last_number(&self, n: u32) -> Result<Number> {
        let s = self.segment(n)?;
        Ok(scan::tail(&s.file, self.seal(n), HEADER, s.size, s.size)?.next)
    }

    fn read_twice(&self, s: &Segment<F::File>, from: u32, to: u32) -> Result<Vec<u8>> {
        let read = || {
            let mut b = vec![0; (to - from) as usize];
            let n = s.file.read_at(&mut b, from.into())?;
            b.truncate(n);
            Ok::<_, Error>(b)
        };
        let mut b = read()?;
        for _ in 0..3 {
            let again = read()?;
            if again == b && b.len() == (to - from) as usize {
                return Ok(b);
            }
            b = again;
        }
        Err(Error::Damaged { file: s.name.clone(), at: from.into() })
    }

    /// The next number, if a sound end record ends at `offset`.
    fn end_before(&self, s: &Segment<F::File>, offset: u32) -> Result<Option<Number>> {
        let Some(at) = offset.checked_sub(END as u32) else { return Ok(None) };
        let head = self.head_at(s, at, END)?;
        Ok(head.and_then(|h| match h.what {
            What::End { next, .. } => Some(next),
            _ => None,
        }))
    }

    /// Whether whole commits end here, as far as it can be seen.
    fn is_place(&self, p: Position) -> Result<bool> {
        if p.segment < self.first
            || p.segment > self.last
            || p.offset < HEADER
            || !p.offset.is_multiple_of(ALIGN as u32)
        {
            return Ok(false);
        }
        let s = match self.segment(p.segment) {
            Err(Error::Damaged { .. }) => return Ok(false),
            s => s?,
        };
        Ok(p.offset <= s.size
            && (p.offset == HEADER
                || p.offset == s.size
                || self.end_before(&s, p.offset)?.is_some()
                || self.head_at(&s, p.offset, FIXED + 16 + record::MAX_KEY)?.is_some()))
    }

    /// The sound head at a place, reading at most `len` bytes, and a second time before giving up.
    fn head_at(&self, s: &Segment<F::File>, at: u32, len: usize) -> Result<Option<Head>> {
        for _ in 0..2 {
            let mut b = vec![0; len];
            let n = s.file.read_at(&mut b, at.into())?;
            b.truncate(n);
            if let Some(h) = record::decode(self.seal(s.number), at, &b) {
                return Ok(Some(h));
            }
        }
        Ok(None)
    }

    /// Begin a segment: its header, by itself, so that a segment with more than a header had a whole one.
    fn begin(&mut self, n: u32, previous_end: u32) -> Result<()> {
        let name = Self::name(self.kind, n, 0);
        let (kind, salt, next) = (self.kind, self.salt, self.next);
        let header = Header { kind, segment: n, generation: 0, previous_end, salt, next };
        let file = self.files.open(&name, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
        if file.size()? > 0 {
            file.truncate(0)?;
        }
        file.write_at(&header.encode(), 0)?;
        file.sync()?;
        // the one before was opened when it was shorter
        self.close(self.last);
        self.close(n);
        (self.last, self.len) = (n, HEADER);
        Ok(())
    }

    /// Write one commit and sync it. Where its records are.
    ///
    /// If there is no room, what arrived of it is cut off again, and if that succeeds `intact` says that the
    /// chain is as it was before: it would be sound to go on.
    pub fn append(&mut self, new: &[New]) -> Result<Vec<At>> {
        self.intact = false;
        let at = self.append_now(new);
        if matches!(at, Err(Error::Full)) {
            self.intact = self.back().is_ok();
        }
        at
    }

    /// Take back a write that did not fit: a commit's, or the header of the segment it was to be in.
    fn back(&self) -> Result<()> {
        if let Some(next) = self.last.checked_add(1) {
            remove(&*self.files, &Self::name(self.kind, next, 0))?;
        }
        let s = self.segment(self.last)?;
        s.file.truncate(self.len.into())?;
        s.file.sync()
    }

    fn append_now(&mut self, new: &[New]) -> Result<Vec<At>> {
        let len = commit_len(new)?;
        // a commit larger than a segment gets one of its own
        if self.len > HEADER && u64::from(self.len) + len > self.size.into() {
            self.begin(self.last.checked_add(1).ok_or(Error::Full)?, self.len)?;
        }
        let (seal, start) = (self.seal(self.last), self.len);
        let mut b = Vec::with_capacity(len as usize);
        let mut next = self.next;
        let mut at = Vec::with_capacity(new.len());
        for n in new {
            let offset = start + b.len() as u32;
            at.push(record::encode(&mut b, seal, offset, &n.what, n.body, n.reserve));
            if let What::Statement { number, .. } = n.what {
                next = next.max(number.saturating_add(1));
            }
        }
        let end = What::End { start, records: new.len() as u32, next };
        let offset = start + b.len() as u32;
        record::encode(&mut b, seal, offset, &end, &[], 0);
        let s = self.segment(self.last)?;
        s.file.write_at(&b, start.into())?;
        s.file.sync()?;
        self.len += b.len() as u32;
        self.next = next;
        Ok(at)
    }

    /// What is at a place where `is` should be.
    pub fn look(&self, at: At, is: &dyn Fn(&What) -> bool) -> Result<Found> {
        if at.segment < self.first || at.segment > self.last {
            return Ok(Found::Other);
        }
        let s = match self.segment(at.segment) {
            Err(Error::Damaged { .. }) => return Ok(Found::Other),
            s => s?,
        };
        let end = u64::from(at.offset) + u64::from(at.len);
        if end > self.end_of(&s).into() || at.offset < HEADER || !at.offset.is_multiple_of(ALIGN as u32) {
            return Ok(Found::Other);
        }
        let most = (at.len as usize).min(FIXED + 16 + record::MAX_KEY);
        Ok(match self.head_at(&s, at.offset, most)? {
            Some(h) if h.at == at && is(&h.what) => Found::It(h),
            Some(_) => Found::Other,
            None => {
                // only if a record or the end follows is it surely a record's place
                let ends = end == u64::from(self.end_of(&s));
                if ends || self.head_at(&s, end as u32, FIXED + 16 + record::MAX_KEY)?.is_some() {
                    Found::Unsound
                } else {
                    Found::Other
                }
            }
        })
    }

    /// Overwrite the bodies of records and sync. Doing it twice is the same as once. A record that is not
    /// what it should be is left alone; one without a sound head is overwritten whole.
    pub fn wipe<'a>(&self, targets: impl Iterator<Item = (At, &'a [u8])>, is: &dyn Fn(&What) -> bool) -> Result<()> {
        let mut touched: Vec<Arc<Segment<F::File>>> = vec![];
        for (at, kept) in targets {
            let found = self.look(at, is)?;
            if matches!(found, Found::Other) {
                continue;
            }
            let s = self.segment(at.segment)?;
            if let Found::It(h) = found {
                let kept = &kept[..kept.len().min(h.area())];
                let mut b = kept.to_vec();
                b.resize(h.area(), 0);
                let mark = record::mark(self.seal(at.segment), at.offset, kept);
                s.file.write_at(&b, u64::from(at.offset) + u64::from(h.head_len))?;
                s.file.write_at(&mark, u64::from(at.offset) + u64::from(MARK_AT))?;
            } else {
                s.file.write_at(&vec![0; at.len as usize], at.offset.into())?;
            }
            if !touched.iter().any(|t| t.name == s.name) {
                touched.push(s);
            }
        }
        touched.iter().try_for_each(|s| s.file.sync())
    }

    /// Read one record and check it.
    pub fn read(&self, at: At) -> Result<(Head, Body)> {
        let s = self.segment(at.segment)?;
        let damaged = || Error::Damaged { file: s.name.clone(), at: at.offset.into() };
        if u64::from(at.offset) + u64::from(at.len) > self.end_of(&s).into() {
            return Err(damaged());
        }
        for _ in 0..2 {
            let mut b = vec![0; at.len as usize];
            let n = s.file.read_at(&mut b, at.offset.into())?;
            b.truncate(n);
            let Some(h) = record::decode(self.seal(at.segment), at.offset, &b).filter(|h| h.at == at) else { continue };
            match h.body(b.get(h.head_len as usize..).unwrap_or_default()) {
                Body::Damaged => {}
                body => return Ok((h, body)),
            }
        }
        Err(damaged())
    }

    /// The error for a record that is not what the index says.
    pub fn damaged(&self, at: At) -> Error {
        let file = self.segment(at.segment).map_or_else(|_| Self::name(self.kind, at.segment, 0), |s| s.name.clone());
        Error::Damaged { file, at: at.offset.into() }
    }

    /// Everything in a segment.
    pub fn scan<'s>(&self, s: &'s Segment<F::File>, from: u32) -> Scanner<'s, F::File> {
        Scanner::new(&s.file, self.seal(s.number), from, self.end_of(s))
    }

    /// Delete every segment before `first`. Nothing in them is needed any more, and the index has all of
    /// what took their place.
    pub fn drop_before(&mut self, first: u32) -> Result<()> {
        write_first(&*self.files, self.first, first)?;
        for n in self.first..first {
            self.close(n);
            remove(&*self.files, &Self::name(self.kind, n, 0))?;
        }
        self.first = first;
        Ok(())
    }
}

const FIRST: &str = "own-first";

fn write_first<F: Files>(files: &F, lowest: u32, first: u32) -> Result<()> {
    let mut b = FIRST_MAGIC.to_vec();
    b.extend(lowest.to_le_bytes());
    b.extend(first.to_le_bytes());
    b.extend(crc32fast::hash(&b).to_le_bytes());
    let f = files.open(FIRST, true)?.ok_or(Error::Invalid("a file layer that makes no file"))?;
    // one after the other: one of them is whole at any time
    for at in [0, COPY as u64] {
        f.write_at(&b, at)?;
        f.sync()?;
    }
    Ok(())
}

/// The first segment of the own facts; those before it are deleted (again: a deletion may not have
/// outlived a power cut).
fn read_first<F: Files>(files: &F, hint: u32) -> Result<u32> {
    let Some(f) = files.open(FIRST, false)? else { return Ok(1) };
    let read = |at: usize| {
        let mut b = [0; 20];
        let n = f.read_at(&mut b, at as u64)?;
        let mut r = Bytes(b.get(..n).unwrap_or_default());
        let mut slot = || {
            let magic = r.array()?;
            let (lowest, first, crc) = (r.u32()?, r.u32()?, r.u32()?);
            let sound = magic == FIRST_MAGIC && crc == crc32fast::hash(&b[..16]) && lowest > 0 && lowest < first;
            sound.then_some((first, lowest))
        };
        Ok::<_, Error>((slot(), n))
    };
    let mut found = None;
    for at in [0, COPY, 0, COPY] {
        found = found.max(read(at)?.0);
    }
    if let Some((first, lowest)) = found {
        for n in lowest..first {
            remove(files, &format!("own-{n:08}"))?;
        }
        return Ok(first);
    }
    if f.size()? <= COPY as u64 {
        // the first copy was never finished, and nothing is deleted before both are
        return Ok(1);
    }
    // both copies are damaged: what is there tells
    let there = |n: u32| files.open(&format!("own-{n:08}"), false).map(|f| f.is_some());
    if hint > 0 && there(hint)? {
        let mut n = hint;
        while n > 1 && there(n - 1)? {
            n -= 1;
        }
        return Ok(n);
    }
    for n in 1..1 << 16 {
        if there(n)? {
            return Ok(n);
        }
    }
    Err(Error::Damaged { file: FIRST.into(), at: 0 })
}
