//! What a chain's writer and its readers have in common: the open segments and where the confirmed part
//! ends. A read takes nothing that is held during a sync.
use super::{
    chain::{Header, Kind, HEADER},
    record::{self, Body, Head, Seal},
    scan::Scanner,
};
use crate::{
    files::{File, Files},
    types::At,
    Error, Result,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// So many files are kept open.
const OPEN: usize = 32;

/// An open segment.
pub(super) struct Segment<F> {
    pub number: u32,
    pub file: F,
    pub name: String,
    /// When it was opened. It may have grown since.
    pub size: u32,
    /// `None`: both copies are damaged, or it was never finished.
    pub header: Option<Header>,
}

/// Which segments there are, and how much of the last one is confirmed.
#[derive(Clone, Copy)]
pub(super) struct Ends {
    pub first: u32,
    pub last: u32,
    pub len: u32,
}

pub(super) struct Shared<F: Files> {
    pub files: Arc<F>,
    pub kind: Kind,
    pub salt: u64,
    ends: Mutex<Ends>,
    /// Of a segment with two files the one that does not count: segment, generation. The new one while it is
    /// written, the old one while it goes.
    copy: Mutex<Option<(u32, u32)>>,
    /// The longest unused first.
    open: Mutex<Vec<Arc<Segment<F::File>>>>,
    /// Held to read by everyone who reads a record, and to write while one is overwritten or a segment
    /// changes its file. Never during a sync.
    gate: RwLock<()>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name of a segment's file.
pub(super) fn name(kind: Kind, segment: u32, generation: u32) -> String {
    match (kind, generation % 2) {
        (Kind::Statements, 0) => format!("log-{segment:08}"),
        (Kind::Statements, _) => format!("log-{segment:08}-b"),
        (Kind::Own, _) => format!("own-{segment:08}"),
    }
}

/// Open a segment, or `None` if there is none, or one that was never finished. `copy` is opened only if there
/// is no other file: it may be on its way out, and not every system deletes a file somebody has open.
pub(super) fn find<F: Files>(
    files: &F,
    kind: Kind,
    segment: u32,
    copy: Option<(u32, u32)>,
) -> Result<Option<Segment<F::File>>> {
    let copy = copy.filter(|c| c.0 == segment).map(|c| name(kind, segment, c.1));
    let mut names: Vec<_> = (0..if kind == Kind::Statements { 2 } else { 1 }).map(|g| name(kind, segment, g)).collect();
    names.sort_by_key(|n| copy.as_ref() == Some(n));
    let mut best: Option<Segment<F::File>> = None;
    for name in names {
        if best.is_some() && copy.as_ref() == Some(&name) {
            break;
        }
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

impl<F: Files> Shared<F> {
    pub fn new(files: Arc<F>, kind: Kind, salt: u64, ends: Ends, copy: Option<(u32, u32)>) -> Self {
        let (ends, copy, open, gate) = (Mutex::new(ends), Mutex::new(copy), Mutex::default(), RwLock::default());
        Shared { files, kind, salt, ends, copy, open, gate }
    }

    pub fn seal(&self, segment: u32) -> Seal {
        Seal { salt: self.salt, segment }
    }

    pub fn ends(&self) -> Ends {
        *lock(&self.ends)
    }

    /// Everything before this is confirmed: readers may have it.
    pub fn publish(&self, ends: Ends) {
        *lock(&self.ends) = ends;
    }

    /// A segment of the chain. One that should be there and is not is damage.
    pub fn segment(&self, n: u32) -> Result<Arc<Segment<F::File>>> {
        let copy = *lock(&self.copy);
        let mut open = lock(&self.open);
        if let Some(i) = open.iter().position(|s| s.number == n) {
            let s = open.remove(i);
            open.push(s);
        } else {
            let s = find(&*self.files, self.kind, n, copy)?;
            let s = s.ok_or_else(|| Error::Damaged { file: name(self.kind, n, 0), at: 0 })?;
            if open.len() >= OPEN {
                open.remove(0);
            }
            open.push(Arc::new(s));
        }
        open.last().cloned().ok_or(Error::Stopped)
    }

    pub fn close(&self, n: u32) {
        lock(&self.open).retain(|s| s.number != n);
    }

    /// Nobody reads a record while this is held. Hold it short, and never during a sync.
    pub fn alone(&self) -> RwLockWriteGuard<'_, ()> {
        self.gate.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn reading(&self) -> RwLockReadGuard<'_, ()> {
        self.gate.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Say which file of a segment does not count, or that there is only one. No reader has a
    /// file of that segment open after this.
    pub fn set_copy(&self, segment: u32, copy: Option<u32>) {
        let _alone = self.alone();
        *lock(&self.copy) = copy.map(|generation| (segment, generation));
        self.close(segment);
    }

    /// The segments before `first` are gone. No reader has one of them open after this.
    pub fn set_first(&self, first: u32) {
        let _alone = self.alone();
        lock(&self.ends).first = first;
        lock(&self.open).retain(|s| s.number >= first);
    }

    /// The end of what counts in a segment.
    pub fn end_of(&self, s: &Segment<F::File>) -> Result<u32> {
        let ends = self.ends();
        if s.number == ends.last {
            return Ok(ends.len);
        }
        Ok(u32::try_from(s.file.size()?).unwrap_or(u32::MAX))
    }

    /// Read one record and check it. Only what is confirmed is found.
    pub fn read(&self, at: At) -> Result<(Head, Body)> {
        let _reading = self.reading();
        let ends = self.ends();
        if at.segment < ends.first || at.segment > ends.last {
            return Err(Error::Damaged { file: name(self.kind, at.segment, 0), at: at.offset.into() });
        }
        let s = self.segment(at.segment)?;
        let damaged = || Error::Damaged { file: s.name.clone(), at: at.offset.into() };
        if u64::from(at.offset) + u64::from(at.len) > self.end_of(&s)?.into() {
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
        let _reading = self.reading();
        let file = self.segment(at.segment).map_or_else(|_| name(self.kind, at.segment, 0), |s| s.name.clone());
        Error::Damaged { file, at: at.offset.into() }
    }

    /// Everything in a segment.
    pub fn scan<'s>(&self, s: &'s Segment<F::File>, from: u32) -> Result<Scanner<'s, F::File>> {
        Ok(Scanner::new(&s.file, self.seal(s.number), from, self.end_of(s)?))
    }
}
